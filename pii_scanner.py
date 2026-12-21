# -*- coding: utf-8 -*-
"""
개인정보 파일 검출기 (PII File Scanner)

PC 전체(또는 지정 폴더)를 돌며 txt / csv / dat / xlsx / xls / docx 등에서
주민등록번호, 휴대폰, 유선전화, 주소, 이름, 이메일, 카드번호, 운전면허번호를 찾아
파일 단위로 목록화한다.

- 외부 라이브러리 없이 동작 (xls 정밀 분석은 xlrd 설치 시 사용, 없으면 원시 분석)
- 화면/결과/캐시에는 마스킹된 값만 남긴다 (검출기 자체가 개인정보를 새로 남기지 않도록)
- PC 부담 최소화: 백그라운드 I/O 우선순위, 파일당 읽기 상한, 빠른 판정(조기 종료), 변경분만 재검사 캐시

실행:  python pii_scanner.py            (GUI)
       python pii_scanner.py --cli 경로 [경로...] [--csv 결과.csv] [--mode low|normal|fast]
"""
from __future__ import annotations

import codecs
import csv
import hashlib
import json
import os
import queue
import re
import sqlite3
import subprocess
import sys
import threading
import time
import zipfile
import xml.etree.ElementTree as ET
from bisect import bisect_right

APP_NAME = "개인정보 파일 검출기"
VERSION = "1.1.0"
IS_WIN = os.name == "nt"

# ════════════════════════════════════════════════════════════════════
# 1. 검출 규칙
# ════════════════════════════════════════════════════════════════════
TYPE_ORDER = ["rrn", "mobile", "tel", "address", "name", "email", "card", "license"]
TYPE_LABEL = {
    "rrn": "주민/외국인번호",
    "mobile": "휴대폰",
    "tel": "유선전화",
    "address": "주소",
    "name": "이름",
    "email": "이메일",
    "card": "카드번호",
    "license": "운전면허",
}
DEFAULT_TYPES = set(TYPE_ORDER)
# 화면/CLI 기본 체크 항목 (나머지는 체크하면 검출). 이름 판단용 문맥은 체크와 상관없이 항상 봄
DEFAULT_CHECKED = {"address", "name"}

# 주민등록번호 / 외국인등록번호: YYMMDD-GNNNNNN (G: 1~8)
RE_RRN = re.compile(
    r"(?<![0-9])(\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01]))"
    r"([ \t]?[-–][ \t]?|)([1-8]\d{6})(?![0-9])"
)
# 휴대폰: 010-1234-5678 / 010 1234 5678 / 01012345678 / 011-123-4567
RE_MOBILE = re.compile(r"(?<![0-9])01[016789][-. ]?\d{3,4}[-. ]?\d{4}(?![0-9])")
# 유선/인터넷전화: 구분자 필수 (오탐 방지)
RE_TEL = re.compile(
    r"(?<![0-9])(?:02|0[3-6][1-5]|070|050[2-8]?|080)[-.) ]\d{3,4}[-. ]\d{4}(?![0-9])"
)
RE_EMAIL = re.compile(r"(?<![\w.+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,10}(?![\w-])")
# 카드번호: 4-4-4-4 (구분자 필수) + Luhn
RE_CARD = re.compile(r"(?<![0-9])[3-6]\d{3}([- ])\d{4}\1\d{4}\1\d{3,4}(?![0-9])")
# 운전면허: 11-12-123456-12
RE_LICENSE = re.compile(r"(?<![0-9])(?:1[1-9]|2[0-8])-\d{2}-\d{6}-\d{2}(?![0-9])")

_SIDO = (
    "서울특별시|서울시|서울|부산광역시|부산시|부산|대구광역시|대구시|대구|인천광역시|인천시|인천|"
    "광주광역시|광주시|광주|대전광역시|대전시|대전|울산광역시|울산시|울산|세종특별자치시|세종시|세종|"
    "경기도|경기|강원특별자치도|강원도|강원|충청북도|충북|충청남도|충남|전북특별자치도|전라북도|전북|"
    "전라남도|전남|경상북도|경북|경상남도|경남|제주특별자치도|제주도|제주"
)
# 시도 + 시군구 + (구) + (읍면) + 도로명/동/리 + (번지)   또는   시도 + 도로명/동 + 번지 (세종 등)
RE_ADDRESS = re.compile(
    r"(?<![가-힣])(?:" + _SIDO + r")[ \t]*"
    r"(?:"
    r"[가-힣]{1,6}(?:시|군|구)(?:[ \t]*[가-힣]{1,5}구)?[ \t]*(?:[가-힣]{1,6}(?:읍|면)[ \t]*)?"
    r"[가-힣0-9]{1,15}(?:로|길|동|리|가)(?:[ \t]*\d{1,5}(?:-\d{1,5})?)?"
    r"|"
    r"[가-힣0-9]{1,15}(?:로|길|동)[ \t]*\d{1,5}(?:-\d{1,5})?"
    r")"
)

# 이름: 단독으로는 오탐이 많으므로
#   (1) '성명/이름/수신인…' 라벨 뒤에 오는 값, 또는
#   (2) 같은 줄(레코드)에 다른 개인정보가 있는 경우의 3글자 이름
# 두 경우에만 센다.
_SURNAMES = (
    "김이박최정강조윤장임한오서신권황안송류유전홍고문양손배백허남심노하곽성차주우구민진나지엄채원천"
    "방공현함변염여추도소석선설마길연위표명반왕금옥육인맹탁국봉"
)
_DOUBLE_SURNAMES = "남궁|황보|제갈|선우|독고|사공|서문"
_NAME_TAIL = r"(?=(?:님|씨|귀하|고객님|고객)?(?:[^가-힣]|$))"
RE_NAME_CTX = re.compile(
    r"(?<![가-힣])(?:(?:" + _DOUBLE_SURNAMES + r")[가-힣]{1,2}|[" + _SURNAMES + r"][가-힣]{2})" + _NAME_TAIL
)
RE_NAME_LABEL = re.compile(
    r"(?:성[ \t]?명|이[ \t]?름|고객명|수신인|수취인|수령인|받는[ \t]?분|보내는[ \t]?분|발송인|예금주|가입자명?|신청인|계약자|회원명)"
    r"[ \t]*[:：=]?[ \t]*([가-힣]{2,4})" + _NAME_TAIL
)
NAME_STOP = set(
    """이메일 주소지 휴대폰 핸드폰 수신인 수취인 수령인 발송인 배송지 배달지 담당자 연락처 고객님 고객명 신청서 우체국
    서비스 문의처 안내문 고지서 반송지 반품지 이용료 요금제 도로명 오피스 회사명 관리비 장애인 대표자 사업자 정기적 신청인
    계약자 가입자 가입일 신청일 발급일 만료일 발송일 접수일 처리일 완료일 도착일 등록일 등록자 수정일 수정자 작성일 작성자
    사용자 관리자 지점명 지사명 본사명 대리점 판매점 공급자 공급가 부가세 청구서 청구액 명세서 영수증 결제일 결제액 납부일
    납부액 배송비 택배사 운송장 우편물 정보란 성명란 이름란 주민번 생년월 기준일 시작일 종료일 최종일 합계액 소계액 전화번
    우편번 상세주 번지수 호수란 동호수 주소록 전송일 송신일 수신일 고객번 회원번 회원명 회원님 고객사 거래처 납입일 납입액
    한국어 한글명 영문명 성별란 남여구 안내서 신청란 확인란 서명란 구분란 비고란 기타란 문의사 공지사 전체수 총건수 건수합
    정상건 오류건 반송건 발송건 접수건 처리건 성공건 실패건 등기번 송장번 차량번 계좌번 금융기 은행명 은행코 지점코 주소코
    이용자 이용일 이용액 이용건 한도액 잔액란 원금액 이자액 유효기 정상적 비정상 남자들 여자들 우리집 우리말 정부청
    주민번호 전화번호 우편번호 휴대전화 연락번호 주소지 생년월일 성별 구분 주소 이름 성명 고객 우편 전화 연락 금액 나이 지역 도시
    주문 배송 송장 유형 정보 차수 차량 조회 하단 상단 정렬 기준 기타 소속 직위 직급 부서 지점 주문자 주문번 수량 단가 합계 소계
    상세 상세주소 도로명주소 지번주소 우편물 등기 반송 반품 비고 순번 번호 일련 일련번호 고객번호 회원번호 고객명 회원 연번""".split()
)
NAME_BAD_END = set("시군읍면로길층번점역청과팀실측별등및외")

ADDR_SIDO_PREFIX = re.compile(r"^(?:" + _SIDO + r")")


def _luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


_RRN_W = (2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5)


def _rrn_checksum_ok(d13: str) -> bool:
    s = sum((ord(d13[i]) - 48) * _RRN_W[i] for i in range(12))
    chk = (11 - (s % 11)) % 10
    last = ord(d13[12]) - 48
    if chk == last:
        return True
    g = ord(d13[6]) - 48
    if g >= 5 and (chk + 2) % 10 == last:  # 구 외국인등록번호 검증식
        return True
    return False


def _ean13_ok(d13: str) -> bool:
    s = sum((ord(d13[i]) - 48) * (1 if i % 2 == 0 else 3) for i in range(12))
    return (10 - s % 10) % 10 == ord(d13[12]) - 48


def valid_rrn(m) -> bool:
    """하이픈 표기 → 날짜/성별자리만 맞으면 인정.
    붙여쓴 13자리 → 검증번호가 맞아야 인정 (바코드·일련번호 오탐 방지).
    (2020.10 이후 발급된 번호는 검증식이 없어 붙여쓴 형태는 놓칠 수 있음)"""
    sep = m.group(2)
    d13 = m.group(1) + m.group(3)
    if sep:
        return True
    if d13.startswith("880") and _ean13_ok(d13):  # 국내 상품 바코드
        return False
    return _rrn_checksum_ok(d13)


def valid_card(m) -> bool:
    return _luhn_ok(re.sub(r"\D", "", m.group(0)))


VALIDATORS = {"rrn": valid_rrn, "card": valid_card}

# 고정길이 DAT 처럼 숫자 필드가 공백 없이 붙어 있는 경우 (예: 주민번호13 + 휴대폰11 = 24자리)
RE_LONG_DIGITS = re.compile(r"(?<![0-9])\d{21,40}(?![0-9])")
_RRN_DATE = re.compile(r"\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])[1-8]")


def _rrn_at(run, i):
    d = run[i:i + 13]
    return len(d) == 13 and _RRN_DATE.match(d) is not None and _rrn_checksum_ok(d)


def _mobile_at(run, i):
    # 붙은 숫자열 안에서는 010만 인정 (011·016 등 구번호까지 허용하면 오탐이 6배)
    return run[i:i + 3] == "010" and len(run) - i >= 11


def split_long_digits(run):
    """숫자열의 앞/뒤에 붙은 주민번호(검증번호 일치)·휴대폰(01X+8자리)만 인정. [(type, offset, len)]"""
    out = []
    i, n = 0, len(run)
    # 앞에서부터 알려진 필드가 연속되는 동안만 분해 (중간 임의 위치 매칭은 오탐이 많아 제외)
    while i < n:
        if _rrn_at(run, i):
            out.append(("rrn", i, 13)); i += 13
        elif _mobile_at(run, i) and run[i + 3] != "0":
            out.append(("mobile", i, 11)); i += 11
        else:
            break
    if i < n:  # 뒤쪽 필드: 끝자리 휴대폰만, 주민번호는 그 휴대폰 바로 앞일 때만 (오탐 억제)
        j = n
        if j - i >= 11 and _mobile_at(run, j - 11) and run[j - 8] != "0":
            tail = [("mobile", j - 11, 11)]
            j -= 11
            if j - i >= 13 and _rrn_at(run, j - 13):
                tail.insert(0, ("rrn", j - 13, 13))
            out.extend(tail)
    return out
REGEXES = [
    ("rrn", RE_RRN),
    ("card", RE_CARD),
    ("license", RE_LICENSE),
    ("mobile", RE_MOBILE),
    ("tel", RE_TEL),
    ("email", RE_EMAIL),
    ("address", RE_ADDRESS),
]


# ── 마스킹 (화면/캐시/내보내기에 원문이 남지 않도록) ─────────────────────
def _digits(s):
    return re.sub(r"\D", "", s)


def mask_rrn(s):
    d = _digits(s)
    return "%s-%s******" % (d[:6], d[6:7])


def mask_phone(s):
    d = _digits(s)
    head = d[:2] if d.startswith("02") else d[:3]
    mid = max(len(d) - len(head) - 4, 0)
    return "%s-%s-%s" % (head, "*" * mid, d[-4:])


def mask_name(s):
    if len(s) <= 2:
        return s[0] + "*"
    return s[0] + "*" * (len(s) - 2) + s[-1]


def mask_email(s):
    local, _, dom = s.partition("@")
    return (local[:2] if len(local) > 2 else local[:1]) + "***@" + dom


def mask_address(s):
    s = " ".join(s.split())
    parts = s.split(" ")
    if len(parts) >= 3:
        return " ".join(parts[:2]) + " ***"
    m = ADDR_SIDO_PREFIX.match(s)
    keep = m.end() if m else 4
    return s[:keep] + (" " if len(parts) > 1 else "") + "***"


def mask_card(s):
    d = _digits(s)
    return "%s-****-****-%s" % (d[:4], d[-4:])


def mask_license(s):
    return s[:6] + "******-**"


MASKERS = {
    "rrn": mask_rrn, "mobile": mask_phone, "tel": mask_phone, "address": mask_address,
    "name": mask_name, "email": mask_email, "card": mask_card, "license": mask_license,
}

MAX_SAMPLES = 20
CTX_RADIUS = 150  # 이름 판단용 '같은 레코드' 범위 (줄바꿈 없는 고정길이 DAT 대비)


class Detector:
    """텍스트 조각을 받아 유형별 건수/마스킹 샘플을 누적한다."""

    def __init__(self, types, stop_after=0):
        self.types = set(types)
        self.stop_after = stop_after
        self.counts = {t: 0 for t in TYPE_ORDER}
        self.samples = {t: [] for t in TYPE_ORDER}
        self.total = 0
        self.done = False

    def _hit(self, t, raw, text, pos, loc):
        self.counts[t] += 1
        self.total += 1
        if len(self.samples[t]) < MAX_SAMPLES:
            self.samples[t].append([MASKERS[t](raw), loc(text, pos)])
        if self.stop_after and self.total >= self.stop_after:
            self.done = True

    def feed(self, text, loc):
        """loc(text, pos) -> 사람이 읽는 위치 문자열"""
        if self.done or not text:
            return
        ctx_pos = []
        excl = []  # 이름 후보에서 제외할 구간 (주소, 이메일 속 한글)
        has_at = "@" in text
        for t, rx in REGEXES:
            if t == "email" and not has_at:
                continue
            check = VALIDATORS.get(t)
            want = t in self.types
            for m in rx.finditer(text):
                if check and not check(m):
                    continue
                ctx_pos.append(m.start())
                if t == "address" or t == "email":
                    excl.append((m.start(), m.end()))
                if want:
                    self._hit(t, m.group(0), text, m.start(), loc)
                    if self.done:
                        return
        for m in RE_LONG_DIGITS.finditer(text):
            for t, off, ln in split_long_digits(m.group(0)):
                pos = m.start() + off
                ctx_pos.append(pos)
                if t in self.types:
                    self._hit(t, m.group(0)[off:off + ln], text, pos, loc)
                    if self.done:
                        return
        if "name" in self.types:
            self._names(text, ctx_pos, excl, loc)

    def _name_ok(self, cand):
        if cand in NAME_STOP or cand[-1] in NAME_BAD_END:
            return False
        return True

    def _names(self, text, ctx_pos, excl, loc):
        excl.sort()
        ex_starts = [a for a, _ in excl]

        def overlaps(a, b):
            i = bisect_right(ex_starts, a) - 1
            if i >= 0 and excl[i][1] > a:
                return True
            j = bisect_right(ex_starts, b - 1) - 1
            return j >= 0 and excl[j][0] < b and excl[j][1] > a

        counted = set()
        labeled_lines = set()
        # (1) 라벨 기반
        for m in RE_NAME_LABEL.finditer(text):
            cand = m.group(1)
            first = cand[:2] if cand[:2] in _DOUBLE_SURNAMES.split("|") else cand[0]
            if first not in _SURNAMES and len(first) == 1:
                continue
            if not self._name_ok(cand):
                continue
            s = m.start(1)
            counted.add(s)
            labeled_lines.add(text.rfind("\n", 0, s))
            self._hit("name", cand, text, s, loc)
            if self.done:
                return
        # (2) 다른 개인정보와 같은 레코드(줄)에 있는 3글자 이름
        #     일반 줄: 줄당 1건 / 줄바꿈 없는 고정길이 레코드: 매칭 위치에서 가장 가까운 이름 1건
        seen_lines = set()
        for p in sorted(ctx_pos)[:50000]:
            ls = text.rfind("\n", 0, p)
            if ls in labeled_lines:
                continue
            le = text.find("\n", p)
            if le == -1:
                le = len(text)
            long_line = (le - ls) > CTX_RADIUS * 4
            if not long_line:
                if ls in seen_lines:
                    continue
                seen_lines.add(ls)
            a = max(ls + 1, p - CTX_RADIUS)
            b = min(le, p + CTX_RADIUS)
            best = None
            for m in RE_NAME_CTX.finditer(text, a, b):
                s = m.start()
                cand = m.group(0)
                if not self._name_ok(cand) or overlaps(s, m.end()):
                    continue
                if not long_line:
                    best = m
                    break
                # 앞쪽(같은 레코드 내 이름이 번호보다 앞서는 경우가 대부분)을 약간 우대
                dist = (p - s) if s <= p else (s - p) * 1.5
                if best is None or dist < best[0]:
                    best = (dist, m)
            if best is None:
                continue
            m = best if not long_line else best[1]
            s = m.start()
            if s in counted:
                continue
            counted.add(s)
            self._hit("name", m.group(0), text, s, loc)
            if self.done:
                return


# ════════════════════════════════════════════════════════════════════
# 2. 파일 형식별 추출기
# ════════════════════════════════════════════════════════════════════
CHUNK = 1 << 20  # 1MB


class SkipFile(Exception):
    pass


def _line_loc(base_holder, unit="줄"):
    def loc(text, pos):
        return "%d%s" % (base_holder[0] + text.count("\n", 0, pos) + 1, unit)
    return loc


def sniff_bytes(head: bytes):
    """'utf-16' | 'text' | None(바이너리)"""
    if head.startswith(b"\xef\xbb\xbf"):
        return "text"
    if head.startswith(b"\xff\xfe") or head.startswith(b"\xfe\xff"):
        return "utf-16"
    if not head:
        return None
    n = len(head)
    nul = head.count(b"\x00")
    if nul:
        odd_nul = head[1::2].count(b"\x00")
        if odd_nul > n * 0.35 and head[0::2].count(b"\x00") < n * 0.05:
            return "utf-16-le"
        if nul > n * 0.01:
            return None
    ctrl = sum(1 for b in head if b < 32 and b not in (9, 10, 12, 13, 27, 26))
    if ctrl > n * 0.05:
        return None
    return "text"


def _decode(chunk: bytes, state):
    """utf-8 우선, 실패 시 cp949(EUC-KR 상위호환). 파일 단위로 결정 기억."""
    enc = state.get("enc")
    if enc == "cp949":
        return chunk.decode("cp949", "replace")
    try:
        s = chunk.decode("utf-8")
        if enc is None and any(b >= 0x80 for b in chunk[:4096]):
            state["enc"] = "utf-8"
        return s
    except UnicodeDecodeError:
        state["enc"] = "cp949"
        return chunk.decode("cp949", "replace")


def scan_text_file(path, det: Detector, max_bytes: int, info: dict):
    base = [0]
    loc = _line_loc(base)
    with open(path, "rb") as f:
        head = f.read(65536)
        kind = sniff_bytes(head)
        if kind is None:
            raise SkipFile("바이너리")
        f.seek(0)
        read = 0
        if kind.startswith("utf-16"):
            info["enc"] = "UTF-16"
            dec = codecs.getincrementaldecoder("utf-16" if kind == "utf-16" else "utf-16-le")("replace")
            carry = ""
            while read < max_bytes and not det.done:
                b = f.read(min(CHUNK, max_bytes - read))
                if not b:
                    break
                read += len(b)
                t = carry + dec.decode(b)
                cut = t.rfind("\n")
                if cut == -1:
                    cut = len(t) - 256 if len(t) > CHUNK else -1
                if cut < 0:
                    carry = t
                    continue
                det.feed(t[: cut + 1], loc)
                base[0] += t.count("\n", 0, cut + 1)
                carry = t[cut + 1:]
            if carry and not det.done:
                det.feed(carry + dec.decode(b"", True), loc)
        else:
            state = {}
            carry = b""
            while read < max_bytes and not det.done:
                b = f.read(min(CHUNK, max_bytes - read))
                if not b:
                    break
                read += len(b)
                data = carry + b
                cut = data.rfind(b"\n")
                if cut == -1:
                    if len(data) <= CHUNK:
                        carry = data
                        continue
                    # 줄바꿈 없는 고정길이 파일: 공백(0x20) 위치에서 자르면 utf-8/cp949 모두 안전
                    cut = data.rfind(b" ", len(data) - 4096)
                    if cut == -1:
                        cut = len(data) - 1
                piece = data[: cut + 1]
                carry = data[cut + 1:]
                t = _decode(piece, state)
                det.feed(t, loc)
                base[0] += piece.count(b"\n")
            if carry and not det.done:
                det.feed(_decode(carry, state), loc)
            info["enc"] = {"cp949": "CP949", "utf-8": "UTF-8"}.get(state.get("enc"), "ASCII")
        if read >= max_bytes and f.read(1):
            info["partial"] = True


def _local(tag):
    return tag.rsplit("}", 1)[-1]


def _fix_numeric_cell(v: str) -> str:
    """엑셀이 숫자로 저장하며 앞자리 0을 잃은 값 복원 (1012345678 → 01012345678 등)"""
    if v.endswith(".0"):
        v = v[:-2]
    if not v.isdigit():
        return v
    if len(v) in (9, 10) and v[0] == "1" and v[1] in "016789":
        return "0" + v
    if len(v) == 12 and v[6] in "34":  # 2000년대생 주민번호 앞 0 손실
        return "0" + v
    return v


class _RowBuffer:
    """행 단위 텍스트를 1MB 정도씩 모아 Detector에 넘긴다 (행번호 매핑 유지)."""

    def __init__(self, det, label):
        self.det, self.label = det, label
        self.rows, self.nums, self.size = [], [], 0

    def add(self, rownum, cells):
        line = "\t".join(c for c in cells if c)
        if not line:
            return
        self.rows.append(line)
        self.nums.append(rownum)
        self.size += len(line) + 1
        if self.size >= CHUNK:
            self.flush()

    def flush(self):
        if not self.rows or self.det.done:
            self.rows, self.nums, self.size = [], [], 0
            return
        text = "\n".join(self.rows)
        nums, label = self.nums, self.label

        def loc(t, pos):
            i = t.count("\n", 0, pos)
            return "%s %d행" % (label, nums[i] if i < len(nums) else 0)

        self.det.feed(text, loc)
        self.rows, self.nums, self.size = [], [], 0


def _xlsx_sheets(z):
    names = set(z.namelist())
    out = []
    try:
        rels = {}
        with z.open("xl/_rels/workbook.xml.rels") as f:
            for el in ET.parse(f).getroot():
                tgt = el.get("Target", "")
                tgt = tgt.lstrip("/")
                if not tgt.startswith("xl/"):
                    tgt = "xl/" + tgt
                rels[el.get("Id")] = tgt
        with z.open("xl/workbook.xml") as f:
            for el in ET.parse(f).getroot().iter():
                if _local(el.tag) == "sheet":
                    rid = None
                    for k, v in el.attrib.items():
                        if _local(k) == "id":
                            rid = v
                    p = rels.get(rid)
                    if p and p in names:
                        out.append((el.get("name", p), p))
    except Exception:
        out = []
    if not out:
        ws = sorted(n for n in names if n.startswith("xl/worksheets/") and n.endswith(".xml"))
        out = [(os.path.basename(n)[:-4], n) for n in ws]
    return out


def scan_xlsx(path, det: Detector, info: dict):
    with open(path, "rb") as f:
        sig = f.read(8)
    if sig.startswith(b"\xd0\xcf\x11\xe0"):
        raise SkipFile("암호 설정된 파일 (내용 확인 불가)")
    try:
        z = zipfile.ZipFile(path)
    except zipfile.BadZipFile:
        raise SkipFile("손상되었거나 엑셀 형식이 아님")
    with z:
        shared = []
        if "xl/sharedStrings.xml" in z.namelist():
            with z.open("xl/sharedStrings.xml") as f:
                buf = []
                in_rph = 0
                for ev, el in ET.iterparse(f, events=("start", "end")):
                    tag = _local(el.tag)
                    if ev == "start":
                        if tag == "rPh":
                            in_rph += 1
                        continue
                    if tag == "rPh":
                        in_rph -= 1
                    elif tag == "t" and not in_rph:
                        buf.append(el.text or "")
                    elif tag == "si":
                        shared.append("".join(buf))
                        buf = []
                        el.clear()
        for sname, spath in _xlsx_sheets(z):
            if det.done:
                break
            rb = _RowBuffer(det, "[%s]" % sname)
            last_r = 0
            with z.open(spath) as f:
                for ev, el in ET.iterparse(f, events=("end",)):
                    if _local(el.tag) != "row":
                        continue
                    try:
                        r = int(el.get("r") or (last_r + 1))
                    except ValueError:
                        r = last_r + 1
                    last_r = r
                    cells = []
                    for c in el:
                        if _local(c.tag) != "c":
                            continue
                        t = c.get("t")
                        val = ""
                        if t == "inlineStr":
                            val = "".join(x.text or "" for x in c.iter() if _local(x.tag) == "t")
                        else:
                            v = None
                            for x in c:
                                if _local(x.tag) == "v":
                                    v = x.text
                                    break
                            if v is None:
                                continue
                            if t == "s":
                                try:
                                    val = shared[int(v)]
                                except (ValueError, IndexError):
                                    val = ""
                            elif t in ("str", "e", "b"):
                                val = v
                            else:
                                val = _fix_numeric_cell(v)
                        cells.append(val)
                    el.clear()
                    rb.add(r, cells)
                    if det.done:
                        break
            rb.flush()
    info["enc"] = "XLSX"


def scan_xls(path, det: Detector, max_bytes: int, info: dict):
    try:
        import xlrd  # type: ignore
    except ImportError:
        xlrd = None
    if xlrd is not None:
        try:
            bk = xlrd.open_workbook(path, on_demand=True)
        except Exception as e:  # 암호화 등
            msg = str(e)
            if "encrypt" in msg.lower():
                raise SkipFile("암호 설정된 파일 (내용 확인 불가)")
            raise SkipFile("열 수 없음: %s" % msg[:60])
        try:
            for i in range(bk.nsheets):
                if det.done:
                    break
                sh = bk.sheet_by_index(i)
                rb = _RowBuffer(det, "[%s]" % sh.name)
                for rx in range(sh.nrows):
                    cells = []
                    for v in sh.row_values(rx):
                        if isinstance(v, float):
                            v = _fix_numeric_cell(repr(int(v)) if v.is_integer() else repr(v))
                        cells.append(str(v) if v != "" else "")
                    rb.add(rx + 1, cells)
                    if det.done:
                        break
                rb.flush()
                bk.unload_sheet(i)
        finally:
            bk.release_resources()
        info["enc"] = "XLS"
        return
    # xlrd 없을 때: 원시 바이트에서 UTF-16LE(한글) + 1바이트(숫자·영문) 문자열을 뽑아 검사
    with open(path, "rb") as f:
        data = f.read(max_bytes)
    parts = []
    for off in (0, 1):
        s = data[off:].decode("utf-16-le", "ignore")
        # 공유문자열은 대체로 행 순서대로 저장되므로 탭으로 이어 붙여 '같은 레코드' 문맥을 살림
        parts.append(re.sub(r"[^\uAC00-\uD7A3\u3131-\u318E0-9A-Za-z@.\-_ :\t()]+", "\t", s))
    parts.append(re.sub(r"[^\x20-\x7e]+", "\n", data.decode("latin-1")))
    det.feed("\n".join(parts), lambda t, p: "(위치 미상)")
    info["enc"] = "XLS(원시분석)"


def scan_docx(path, det: Detector, info: dict):
    with open(path, "rb") as f:
        if f.read(8).startswith(b"\xd0\xcf\x11\xe0"):
            raise SkipFile("암호 설정된 파일 (내용 확인 불가)")
    try:
        z = zipfile.ZipFile(path)
    except zipfile.BadZipFile:
        raise SkipFile("손상되었거나 워드 형식이 아님")
    with z:
        if "word/document.xml" not in z.namelist():
            raise SkipFile("본문 없음")
        rb = _RowBuffer(det, "문단")
        n = 0
        with z.open("word/document.xml") as f:
            buf = []
            for ev, el in ET.iterparse(f, events=("end",)):
                tag = _local(el.tag)
                if tag == "t":
                    buf.append(el.text or "")
                elif tag == "tab":
                    buf.append("\t")
                elif tag == "p":
                    n += 1
                    rb.add(n, ["".join(buf)])
                    buf = []
                    el.clear()
                    if det.done:
                        break
        rb.flush()
    info["enc"] = "DOCX"


# ════════════════════════════════════════════════════════════════════
# 3. 파일 단위 검사
# ════════════════════════════════════════════════════════════════════
DEFAULT_EXTS = ".txt .csv .tsv .dat .log .prn .out .xlsx .xlsm .xls .docx"
DEFAULT_EXCLUDES = (
    "Windows, Program Files, Program Files (x86), ProgramData\\Microsoft, System Volume Information, "
    "$WinREAgent, Recovery, PerfLogs, MSOCache, Intel, AMD, NVIDIA, "
    "node_modules, .git, .svn, __pycache__, site-packages, .gradle, .m2, .vscode, "
    "AppData\\Local\\Microsoft\\Windows\\WebCache, AppData\\Local\\Packages, AppData\\Local\\Google\\Chrome, "
    "AppData\\Local\\Microsoft\\Edge"
)


class FileResult:
    __slots__ = ("path", "size", "mtime", "counts", "samples", "partial", "truncated", "error", "enc")

    def __init__(self, path, size, mtime):
        self.path, self.size, self.mtime = path, size, mtime
        self.counts = {t: 0 for t in TYPE_ORDER}
        self.samples = {t: [] for t in TYPE_ORDER}
        self.partial = False      # 읽기 상한으로 일부만 검사
        self.truncated = False    # 빠른 판정으로 조기 종료
        self.error = ""
        self.enc = ""

    @property
    def total(self):
        return sum(self.counts.values())

    @property
    def risk(self):
        """3=상, 2=중, 1=하, 0=없음, -1=검사불가"""
        if self.error:
            return -1
        c = self.counts
        total = self.total
        if total == 0:
            return 0
        kinds = sum(1 for v in c.values() if v)
        if c["rrn"] or c["card"] or c["license"]:
            return 3
        if kinds >= 3 or total >= 100:
            return 3
        if kinds >= 2 or total >= 10:
            return 2
        return 1

    def to_json(self):
        return json.dumps({"c": self.counts, "s": self.samples, "p": self.partial,
                           "t": self.truncated, "e": self.error, "n": self.enc}, ensure_ascii=False)

    @classmethod
    def from_json(cls, path, size, mtime, s):
        r = cls(path, size, mtime)
        d = json.loads(s)
        r.counts.update(d.get("c", {}))
        r.samples.update(d.get("s", {}))
        r.partial, r.truncated = d.get("p", False), d.get("t", False)
        r.error, r.enc = d.get("e", ""), d.get("n", "")
        return r


def scan_file(path, size, mtime, types, max_bytes, stop_after) -> FileResult:
    res = FileResult(path, size, mtime)
    det = Detector(types, stop_after)
    info = {}
    ext = os.path.splitext(path)[1].lower()
    try:
        if ext in (".xlsx", ".xlsm"):
            scan_xlsx(path, det, info)
        elif ext == ".xls":
            scan_xls(path, det, max_bytes, info)
        elif ext == ".docx":
            scan_docx(path, det, info)
        else:
            scan_text_file(path, det, max_bytes, info)
    except SkipFile as e:
        msg = str(e)
        if msg == "바이너리":
            info["skip"] = True
        else:
            res.error = msg
    except PermissionError:
        res.error = "접근 권한 없음 / 다른 프로그램이 사용 중"
    except (OSError, ET.ParseError, zipfile.BadZipFile, RuntimeError, ValueError) as e:
        res.error = "읽기 실패: %s" % str(e)[:80]
    except MemoryError:
        res.error = "메모리 부족"
    res.counts = det.counts
    res.samples = det.samples
    res.truncated = det.done
    res.partial = bool(info.get("partial"))
    res.enc = info.get("enc", "")
    if info.get("skip"):
        res.enc = "SKIP"
    return res


# ════════════════════════════════════════════════════════════════════
# 4. 스캐너 (탐색 스레드 → 검사 스레드 → 결과 수집 스레드)
# ════════════════════════════════════════════════════════════════════
LOAD_MODES = {
    "low": {"label": "저부하 (권장 · 업무 중)", "workers": 1, "sleep": 0.004},
    "normal": {"label": "보통", "workers": 2, "sleep": 0.0},
    "fast": {"label": "빠르게 (퇴근 후)", "workers": 4, "sleep": 0.0},
}


def _set_thread_priority(mode):
    """검사 스레드만 낮은 CPU·디스크 우선순위로 – 화면과 다른 업무 프로그램은 영향 최소화"""
    try:
        if IS_WIN:
            import ctypes
            k = ctypes.windll.kernel32
            h = k.GetCurrentThread()
            if mode == "low":
                k.SetThreadPriority(h, 0x00010000)  # THREAD_MODE_BACKGROUND_BEGIN (I/O·메모리 우선순위도 낮춤)
            elif mode == "normal":
                k.SetThreadPriority(h, -1)  # BELOW_NORMAL
    except Exception:
        pass


def list_fixed_drives(include_removable=False):
    if not IS_WIN:
        return ["/"]
    import ctypes
    k = ctypes.windll.kernel32
    mask = k.GetLogicalDrives()
    out = []
    for i in range(26):
        if mask & (1 << i):
            root = "%s:\\" % chr(65 + i)
            t = k.GetDriveTypeW(ctypes.c_wchar_p(root))
            if t == 3 or (include_removable and t == 2):  # FIXED / REMOVABLE
                out.append(root)
    return out


def cache_dir():
    base = os.environ.get("LOCALAPPDATA") or os.path.join(os.path.expanduser("~"), ".cache")
    d = os.path.join(base, "PIIScanner")
    os.makedirs(d, exist_ok=True)
    return d


class ScanConfig:
    def __init__(self, targets, exts=DEFAULT_EXTS, include_noext=False, excludes=DEFAULT_EXCLUDES,
                 types=None, max_read_mb=100, stop_after=300, mode="low", use_cache=True,
                 max_file_mb=0):
        self.targets = list(targets)
        self.exts = set(e.strip().lower() if e.strip().startswith(".") else "." + e.strip().lower()
                        for e in re.split(r"[\s,;]+", exts) if e.strip())
        self.include_noext = include_noext
        ex = [e.strip().strip("\\/").lower().replace("/", "\\") for e in re.split(r"[,;\n]+", excludes) if e.strip()]
        self.ex_names = set(e for e in ex if "\\" not in e)
        self.ex_tails = tuple("\\" + e for e in ex if "\\" in e)
        self.types = set(types) if types else set(DEFAULT_CHECKED)
        self.max_bytes = int(max_read_mb * 1024 * 1024) if max_read_mb else 1 << 62
        self.stop_after = int(stop_after or 0)
        self.mode = mode
        self.use_cache = use_cache
        self.max_file_bytes = int(max_file_mb * 1024 * 1024) if max_file_mb else 0

    def signature(self):
        raw = json.dumps([VERSION, sorted(self.types), self.max_bytes, self.stop_after])
        return hashlib.sha1(raw.encode()).hexdigest()[:16]


class Scanner:
    def __init__(self, cfg: ScanConfig, out_q: "queue.Queue"):
        self.cfg = cfg
        self.out_q = out_q
        self.stop_ev = threading.Event()
        self.run_ev = threading.Event()
        self.run_ev.set()
        mode = LOAD_MODES.get(cfg.mode, LOAD_MODES["low"])
        self.n_workers = mode["workers"]
        self.sleep = mode["sleep"]
        self.path_q = queue.Queue(maxsize=2000)
        self.res_q = queue.Queue(maxsize=2000)
        self.lock = threading.Lock()
        self.stats = {"dirs": 0, "candidates": 0, "scanned": 0, "found": 0, "cached": 0,
                      "skipped": 0, "errors": 0, "denied_dirs": 0, "bytes": 0}
        self.current = ""
        self.started = 0.0
        self.finished = False
        self.sig = cfg.signature()
        self.db_path = os.path.join(cache_dir(), "scan_cache.db") if cfg.use_cache else None
        self.threads = []

    # ── 제어 ──
    def start(self):
        self.started = time.time()
        if self.db_path:
            con = sqlite3.connect(self.db_path)
            con.execute("PRAGMA journal_mode=WAL")
            con.execute("CREATE TABLE IF NOT EXISTS files(path TEXT PRIMARY KEY, size INT, mtime REAL, sig TEXT, res TEXT)")
            con.commit()
            con.close()
        t = threading.Thread(target=self._walk, name="walker", daemon=True)
        self.threads.append(t)
        for i in range(self.n_workers):
            self.threads.append(threading.Thread(target=self._work, name="worker%d" % i, daemon=True))
        self.threads.append(threading.Thread(target=self._sink, name="sink", daemon=True))
        for t in self.threads:
            t.start()

    def pause(self):
        self.run_ev.clear()

    def resume(self):
        self.run_ev.set()

    @property
    def paused(self):
        return not self.run_ev.is_set()

    def stop(self):
        self.stop_ev.set()
        self.run_ev.set()

    def _bump(self, key, n=1):
        with self.lock:
            self.stats[key] += n

    # ── 탐색 ──
    def _excluded_dir(self, name, path):
        if name.lower() in self.cfg.ex_names:
            return True
        if self.cfg.ex_tails:
            p = path.lower().replace("/", "\\").rstrip("\\")
            return p.endswith(self.cfg.ex_tails)
        return False

    def _walk(self):
        _set_thread_priority(self.cfg.mode)
        con = None
        if self.db_path:
            con = sqlite3.connect(self.db_path)
        cfg = self.cfg
        own_dir = cache_dir().lower()
        try:
            for root in cfg.targets:
                stack = [root]
                while stack:
                    if self.stop_ev.is_set():
                        return
                    self.run_ev.wait()
                    d = stack.pop()
                    self.current = d
                    try:
                        it = os.scandir(d)
                    except (PermissionError, FileNotFoundError, NotADirectoryError, OSError):
                        self._bump("denied_dirs")
                        continue
                    self._bump("dirs")
                    subdirs = []
                    with it:
                        for e in it:
                            if self.stop_ev.is_set():
                                return
                            try:
                                if e.is_dir(follow_symlinks=False):
                                    if e.is_symlink() or self._is_reparse(e):
                                        continue
                                    if self._excluded_dir(e.name, e.path) or e.path.lower() == own_dir:
                                        continue
                                    subdirs.append(e.path)
                                    continue
                                if not e.is_file(follow_symlinks=False):
                                    continue
                            except OSError:
                                continue
                            ext = os.path.splitext(e.name)[1].lower()
                            if ext:
                                if ext not in cfg.exts:
                                    continue
                            elif not cfg.include_noext:
                                continue
                            try:
                                st = e.stat(follow_symlinks=False)
                            except OSError:
                                continue
                            if st.st_size < 16:
                                continue
                            if cfg.max_file_bytes and st.st_size > cfg.max_file_bytes:
                                self._bump("skipped")
                                continue
                            self._bump("candidates")
                            if con is not None:
                                row = con.execute("SELECT size, mtime, sig, res FROM files WHERE path=?", (e.path,)).fetchone()
                                if row and row[0] == st.st_size and abs(row[1] - st.st_mtime) < 1e-3 and row[2] == self.sig:
                                    self._bump("cached")
                                    r = FileResult.from_json(e.path, st.st_size, st.st_mtime, row[3])
                                    if r.total or r.error:
                                        self.res_q.put(("cached", r))
                                    continue
                            self.path_q.put((e.path, st.st_size, st.st_mtime))
                    stack.extend(reversed(subdirs))
        finally:
            if con is not None:
                con.close()
            for _ in range(self.n_workers):
                self.path_q.put(None)

    @staticmethod
    def _is_reparse(e):
        if not IS_WIN:
            return False
        try:
            return bool(e.stat(follow_symlinks=False).st_file_attributes & 0x400)
        except (OSError, AttributeError):
            return False

    # ── 검사 ──
    def _work(self):
        _set_thread_priority(self.cfg.mode)
        cfg = self.cfg
        while True:
            item = self.path_q.get()
            if item is None:
                self.res_q.put(None)
                return
            if self.stop_ev.is_set():
                continue
            self.run_ev.wait()
            path, size, mtime = item
            self.current = path
            r = scan_file(path, size, mtime, cfg.types, cfg.max_bytes, cfg.stop_after)
            self.res_q.put(("new", r))
            if self.sleep:
                time.sleep(self.sleep)

    # ── 수집 (캐시 저장 + 화면 전달) ──
    def _sink(self):
        con = sqlite3.connect(self.db_path) if self.db_path else None
        ended = 0
        pending = 0
        try:
            while ended < self.n_workers:
                item = self.res_q.get()
                if item is None:
                    ended += 1
                    continue
                kind, r = item
                if kind == "new":
                    self._bump("scanned")
                    self._bump("bytes", min(r.size, self.cfg.max_bytes))
                    if r.enc == "SKIP":
                        self._bump("skipped")
                    if con is not None and not self.stop_ev.is_set():
                        con.execute("INSERT OR REPLACE INTO files VALUES (?,?,?,?,?)",
                                    (r.path, r.size, r.mtime, self.sig, r.to_json()))
                        pending += 1
                        if pending >= 300:
                            con.commit()
                            pending = 0
                if r.error:
                    self._bump("errors")
                    self.out_q.put(("result", r))
                elif r.total:
                    self._bump("found")
                    self.out_q.put(("result", r))
        finally:
            if con is not None:
                con.commit()
                con.close()
            self.finished = True
            self.out_q.put(("done", None))


def _trash_windows(path):
    """윈도우 휴지통으로 이동 (SHFileOperationW, 복구 가능)"""
    import ctypes
    from ctypes import wintypes

    class SHFILEOPSTRUCTW(ctypes.Structure):
        _fields_ = [("hwnd", wintypes.HWND), ("wFunc", wintypes.UINT), ("pFrom", wintypes.LPCWSTR),
                    ("pTo", wintypes.LPCWSTR), ("fFlags", ctypes.c_ushort), ("fAnyOperationsAborted", wintypes.BOOL),
                    ("hNameMappings", ctypes.c_void_p), ("lpszProgressTitle", wintypes.LPCWSTR)]
    op = SHFILEOPSTRUCTW()
    op.wFunc = 3  # FO_DELETE
    op.pFrom = os.path.abspath(path) + "\0"
    op.fFlags = 0x40 | 0x10 | 0x04 | 0x400  # ALLOWUNDO | NOCONFIRMATION | SILENT | NOERRORUI
    rc = ctypes.windll.shell32.SHFileOperationW(ctypes.byref(op))
    if rc != 0 or op.fAnyOperationsAborted or os.path.exists(path):
        raise OSError("휴지통 이동 실패 (코드 %s) – 다른 프로그램이 사용 중인지 확인" % rc)


def trash_available():
    if IS_WIN:
        return True
    try:
        import send2trash  # type: ignore  # noqa: F401
        return True
    except ImportError:
        return False


def move_to_trash(path):
    if IS_WIN:
        _trash_windows(path)
    else:
        import send2trash  # type: ignore
        send2trash.send2trash(path)


def wipe_delete(path):
    """0으로 한 번 덮어쓴 뒤 삭제 (복구 불가). SSD 는 기기 특성상 완전 소거가 보장되지 않음"""
    size = os.path.getsize(path)
    if IS_WIN:
        try:
            os.chmod(path, 0o666)  # 읽기 전용 해제
        except OSError:
            pass
    with open(path, "r+b") as f:
        zero = b"\0" * (1 << 20)
        left = size
        while left > 0:
            n = min(left, len(zero))
            f.write(zero[:n])
            left -= n
        f.flush()
        os.fsync(f.fileno())
    os.remove(path)


def log_deletion(rows):
    """삭제 기록 (경로·크기·방법만, 내용 없음): %LOCALAPPDATA%\\PIIScanner\\delete_log.csv"""
    p = os.path.join(cache_dir(), "delete_log.csv")
    new = not os.path.exists(p)
    try:
        user = os.environ.get("USERNAME") or os.environ.get("USER") or ""
        host = os.environ.get("COMPUTERNAME") or ""
        with open(p, "a", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f)
            if new:
                w.writerow(["일시", "PC", "사용자", "방법", "경로", "크기", "결과"])
            for method, path, size, result in rows:
                w.writerow([time.strftime("%Y-%m-%d %H:%M:%S"), host, user, method, path, size, result])
    except OSError:
        pass
    return p


def clear_cache():
    p = os.path.join(cache_dir(), "scan_cache.db")
    for suf in ("", "-wal", "-shm"):
        try:
            os.remove(p + suf)
        except OSError:
            pass


RISK_TEXT = {3: "상", 2: "중", 1: "하", 0: "-", -1: "검사불가"}


def export_csv(results, out_path):
    with open(out_path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["위험도", "파일명", "폴더", "크기(KB)", "수정일"] + [TYPE_LABEL[t] for t in TYPE_ORDER]
                   + ["합계", "비고", "예시(마스킹)"])
        for r in results:
            note = []
            if r.error:
                note.append(r.error)
            if r.truncated:
                note.append("빠른판정(이상)")
            if r.partial:
                note.append("일부만 검사")
            ex = []
            for t in TYPE_ORDER:
                if r.samples.get(t):
                    ex.append("%s:%s" % (TYPE_LABEL[t], r.samples[t][0][0]))
            w.writerow([RISK_TEXT[r.risk], os.path.basename(r.path), os.path.dirname(r.path),
                        round(r.size / 1024, 1), time.strftime("%Y-%m-%d %H:%M", time.localtime(r.mtime))]
                       + [r.counts.get(t, 0) for t in TYPE_ORDER]
                       + [r.total, " / ".join(note), " | ".join(ex)])


# ════════════════════════════════════════════════════════════════════
# 5. CLI
# ════════════════════════════════════════════════════════════════════
def run_cli(argv):
    import argparse
    ap = argparse.ArgumentParser(description=APP_NAME + " (CLI)")
    ap.add_argument("paths", nargs="*", help="검사할 폴더 (생략 시 모든 고정 드라이브)")
    ap.add_argument("--csv", help="결과 CSV 저장 경로")
    ap.add_argument("--mode", default="normal", choices=list(LOAD_MODES))
    ap.add_argument("--no-cache", action="store_true")
    ap.add_argument("--stop-after", type=int, default=300)
    ap.add_argument("--max-read-mb", type=int, default=100)
    ap.add_argument("--noext", action="store_true", help="확장자 없는 파일도 검사")
    ap.add_argument("--types", default=",".join(t for t in TYPE_ORDER if t in DEFAULT_CHECKED),
                    help="검출 항목 (쉼표 구분, all=전체): " + ",".join(TYPE_ORDER))
    a = ap.parse_args(argv)
    types = set(TYPE_ORDER) if a.types == "all" else set(t.strip() for t in a.types.split(",") if t.strip() in TYPE_LABEL)
    cfg = ScanConfig(a.paths or list_fixed_drives(), types=types, mode=a.mode, use_cache=not a.no_cache,
                     stop_after=a.stop_after, max_read_mb=a.max_read_mb, include_noext=a.noext)
    q = queue.Queue()
    sc = Scanner(cfg, q)
    sc.start()
    results = []
    while True:
        kind, r = q.get()
        if kind == "done":
            break
        results.append(r)
    results.sort(key=lambda r: (-r.risk, -r.total))
    el = time.time() - sc.started
    s = sc.stats
    print("검사 %d개 (캐시 %d) / 검출 %d개 / 검사불가 %d개 / 폴더 %d / %.1f초"
          % (s["scanned"], s["cached"], s["found"], s["errors"], s["dirs"], el))
    for r in results:
        cnt = " ".join("%s=%d" % (TYPE_LABEL[t], r.counts[t]) for t in TYPE_ORDER if r.counts[t])
        print("[%s] %s  %s%s" % (RISK_TEXT[r.risk], r.path, cnt or r.error, " (+)" if r.truncated else ""))
    if a.csv:
        export_csv(results, a.csv)
        print("CSV 저장:", a.csv)
    return results, sc


# ════════════════════════════════════════════════════════════════════
# 6. GUI (tkinter)
# ════════════════════════════════════════════════════════════════════
def run_gui():
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox
    import tkinter.font as tkfont

    if IS_WIN:
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass

    C = {
        "bg": "#f4f6fa", "card": "#ffffff", "line": "#dde3ec", "text": "#1d2433", "sub": "#667085",
        "navy": "#1b2a4a", "blue": "#2f6fed", "blue_d": "#1f57c8",
        "hi_bg": "#fde4e2", "hi_fg": "#b42318", "mid_bg": "#fff1d6", "mid_fg": "#a15c07",
        "lo_bg": "#eef4ff", "lo_fg": "#2f5bb7", "na_bg": "#eceff3", "na_fg": "#5b6472",
    }

    class App:
        FOOT = "더블클릭: 상세 보기 · Ctrl/Shift+클릭: 여러 개 선택 · Ctrl+A: 전체 선택 · Delete: 삭제 · 우클릭: 메뉴"
        COLS = [
            ("risk", "위험", 58, "center"), ("fname", "파일명", 220, "w"), ("folder", "폴더", 330, "w"),
            ("size", "크기", 72, "e"), ("mtime", "수정일", 130, "center"),
            ("rrn", "주민", 52, "e"), ("mobile", "휴대폰", 58, "e"), ("tel", "전화", 52, "e"),
            ("address", "주소", 52, "e"), ("name", "이름", 52, "e"), ("email", "메일", 52, "e"),
            ("etc", "카드·면허", 66, "e"), ("total", "합계", 62, "e"),
        ]

        def __init__(self, root):
            self.root = root
            self.q = queue.Queue()
            self.scanner = None
            self.results = {}      # path -> FileResult
            self.iid_of = {}       # path -> tree iid (현재 표시 중)
            self.tree_path = {}    # tree iid -> path
            self.sort_col, self.sort_rev = "risk", True
            self.dirty = False
            root.title("%s v%s" % (APP_NAME, VERSION))
            root.geometry("1320x860")
            root.minsize(1060, 680)
            root.configure(bg=C["bg"])
            self._fonts()
            self._style()
            self._build()
            self._set_targets_all()
            root.after(150, self._poll)
            root.protocol("WM_DELETE_WINDOW", self._on_close)

        # ── 스타일 ──
        def _fonts(self):
            fams = set(tkfont.families())
            fam = next((f for f in ("맑은 고딕", "Malgun Gothic", "Noto Sans CJK KR", "NanumGothic", "Noto Sans KR")
                        if f in fams), None)
            self.fam = fam or tkfont.nametofont("TkDefaultFont").actual("family")
            for n in ("TkDefaultFont", "TkTextFont", "TkHeadingFont", "TkMenuFont"):
                tkfont.nametofont(n).configure(family=self.fam, size=10)
            self.f_title = (self.fam, 15, "bold")
            self.f_bold = (self.fam, 10, "bold")
            self.f_small = (self.fam, 9)
            self.f_num = (self.fam, 18, "bold")

        def _style(self):
            s = ttk.Style()
            try:
                s.theme_use("clam")
            except tk.TclError:
                pass
            s.configure(".", background=C["bg"], foreground=C["text"], font=(self.fam, 10))
            s.configure("Card.TFrame", background=C["card"])
            s.configure("Card.TLabel", background=C["card"])
            s.configure("Sub.TLabel", background=C["card"], foreground=C["sub"], font=self.f_small)
            s.configure("Sec.TLabel", background=C["card"], foreground=C["text"], font=self.f_bold)
            s.configure("Card.TCheckbutton", background=C["card"])
            s.map("Card.TCheckbutton", background=[("active", C["card"])])
            s.configure("Card.TRadiobutton", background=C["card"])
            s.map("Card.TRadiobutton", background=[("active", C["card"])])
            s.configure("Primary.TButton", background=C["blue"], foreground="white", font=self.f_bold,
                        padding=(18, 7), borderwidth=0)
            s.map("Primary.TButton", background=[("disabled", "#a9bde8"), ("active", C["blue_d"])])
            s.configure("TButton", padding=(10, 5))
            s.configure("Danger.TButton", foreground=C["hi_fg"], padding=(10, 5))
            s.map("Danger.TButton", background=[("active", C["hi_bg"])])
            s.configure("Treeview", rowheight=26, font=(self.fam, 10), background="white",
                        fieldbackground="white", borderwidth=0)
            s.configure("Treeview.Heading", font=self.f_bold, background="#eef1f6", foreground=C["text"],
                        relief="flat", padding=(4, 5))
            s.map("Treeview.Heading", background=[("active", "#e2e7f0")])
            s.map("Treeview", background=[("selected", "#cfe0ff")], foreground=[("selected", C["text"])])
            s.configure("TProgressbar", troughcolor="#e4e9f2", background=C["blue"], thickness=6)

        # ── 화면 구성 ──
        def _build(self):
            root = self.root
            hdr = tk.Frame(root, bg=C["navy"], height=56)
            hdr.pack(fill="x")
            tk.Label(hdr, text="🔒  " + APP_NAME, bg=C["navy"], fg="white", font=self.f_title).pack(side="left", padx=18, pady=12)
            tk.Label(hdr, text="작업 후 남아 있는 우편물 데이터(개인정보) 파일을 찾아냅니다 · 결과는 모두 마스킹 표시",
                     bg=C["navy"], fg="#b8c4dd", font=self.f_small).pack(side="left", pady=(18, 10))

            body = tk.Frame(root, bg=C["bg"])
            body.pack(fill="both", expand=True, padx=14, pady=12)

            # 설정 카드
            card = ttk.Frame(body, style="Card.TFrame", padding=(16, 12))
            card.pack(fill="x")
            card.columnconfigure(1, weight=1)

            ttk.Label(card, text="검사 대상", style="Sec.TLabel").grid(row=0, column=0, sticky="w", pady=3)
            tf = ttk.Frame(card, style="Card.TFrame")
            tf.grid(row=0, column=1, columnspan=2, sticky="ew", pady=3)
            tf.columnconfigure(0, weight=1)
            self.v_targets = tk.StringVar()
            ttk.Entry(tf, textvariable=self.v_targets).grid(row=0, column=0, sticky="ew", padx=(0, 6))
            ttk.Button(tf, text="전체 PC", command=self._set_targets_all).grid(row=0, column=1, padx=2)
            ttk.Button(tf, text="폴더 추가…", command=self._add_folder).grid(row=0, column=2, padx=2)
            self.v_removable = tk.BooleanVar(value=False)
            ttk.Checkbutton(tf, text="USB 포함", variable=self.v_removable, style="Card.TCheckbutton",
                            command=self._set_targets_all).grid(row=0, column=3, padx=(8, 0))

            ttk.Label(card, text="검출 항목", style="Sec.TLabel").grid(row=1, column=0, sticky="w", pady=3)
            tyf = ttk.Frame(card, style="Card.TFrame")
            tyf.grid(row=1, column=1, columnspan=2, sticky="w", pady=3)
            self.v_types = {}
            for i, t in enumerate(TYPE_ORDER):
                v = tk.BooleanVar(value=t in DEFAULT_CHECKED)
                self.v_types[t] = v
                ttk.Checkbutton(tyf, text=TYPE_LABEL[t], variable=v, style="Card.TCheckbutton").grid(row=0, column=i, padx=(0, 14))

            ttk.Label(card, text="검사 옵션", style="Sec.TLabel").grid(row=2, column=0, sticky="w", pady=3)
            of = ttk.Frame(card, style="Card.TFrame")
            of.grid(row=2, column=1, columnspan=2, sticky="ew", pady=3)
            ttk.Label(of, text="PC 부하", style="Card.TLabel").pack(side="left")
            self.v_mode = tk.StringVar(value=LOAD_MODES["low"]["label"])
            ttk.Combobox(of, textvariable=self.v_mode, state="readonly", width=20,
                         values=[m["label"] for m in LOAD_MODES.values()]).pack(side="left", padx=(6, 16))
            ttk.Label(of, text="빠른 판정", style="Card.TLabel").pack(side="left")
            self.v_stop = tk.IntVar(value=300)
            ttk.Spinbox(of, from_=0, to=100000, increment=100, textvariable=self.v_stop, width=7).pack(side="left", padx=(6, 2))
            ttk.Label(of, text="건 발견 시 다음 파일 (0=끝까지)", style="Sub.TLabel").pack(side="left", padx=(0, 16))
            ttk.Label(of, text="파일당 최대", style="Card.TLabel").pack(side="left")
            self.v_maxmb = tk.IntVar(value=100)
            ttk.Spinbox(of, from_=0, to=100000, increment=50, textvariable=self.v_maxmb, width=6).pack(side="left", padx=(6, 2))
            ttk.Label(of, text="MB 읽기", style="Sub.TLabel").pack(side="left", padx=(0, 16))
            self.v_cache = tk.BooleanVar(value=True)
            ttk.Checkbutton(of, text="바뀐 파일만 재검사", variable=self.v_cache, style="Card.TCheckbutton").pack(side="left")

            self.adv_open = tk.BooleanVar(value=False)
            self.btn_adv = ttk.Button(card, text="고급 설정 ▾", command=self._toggle_adv)
            self.btn_adv.grid(row=2, column=3, sticky="e", padx=(8, 0))

            self.adv = ttk.Frame(card, style="Card.TFrame")
            self.adv.columnconfigure(1, weight=1)
            ttk.Label(self.adv, text="확장자", style="Sec.TLabel").grid(row=0, column=0, sticky="w", pady=3)
            self.v_exts = tk.StringVar(value=DEFAULT_EXTS)
            ttk.Entry(self.adv, textvariable=self.v_exts).grid(row=0, column=1, sticky="ew", pady=3, padx=(0, 8))
            self.v_noext = tk.BooleanVar(value=False)
            ttk.Checkbutton(self.adv, text="확장자 없는 파일 포함", variable=self.v_noext, style="Card.TCheckbutton").grid(row=0, column=2, sticky="w")
            ttk.Label(self.adv, text="제외 폴더", style="Sec.TLabel").grid(row=1, column=0, sticky="nw", pady=3)
            self.t_ex = tk.Text(self.adv, height=3, font=self.f_small, relief="solid", bd=1, wrap="word",
                                highlightthickness=0)
            self.t_ex.insert("1.0", DEFAULT_EXCLUDES)
            self.t_ex.grid(row=1, column=1, columnspan=2, sticky="ew", pady=3, padx=(0, 8))
            ttk.Label(self.adv, text="※ 폴더 이름(예: node_modules) 또는 경로 끝부분(예: AppData\\Local\\Packages)을 쉼표로 구분",
                      style="Sub.TLabel").grid(row=2, column=1, sticky="w")
            ttk.Button(self.adv, text="검사 기록(캐시) 초기화", command=self._clear_cache).grid(row=2, column=2, sticky="e", padx=(0, 8))

            # 실행 바
            run = ttk.Frame(body, style="Card.TFrame", padding=(16, 10))
            run.pack(fill="x", pady=(10, 0))
            self.btn_start = ttk.Button(run, text="▶  검사 시작", style="Primary.TButton", command=self._start)
            self.btn_start.pack(side="left")
            self.btn_pause = ttk.Button(run, text="⏸ 일시정지", command=self._pause, state="disabled")
            self.btn_pause.pack(side="left", padx=(8, 4))
            self.btn_stop = ttk.Button(run, text="■ 중지", command=self._stop, state="disabled")
            self.btn_stop.pack(side="left")
            sf = ttk.Frame(run, style="Card.TFrame")
            sf.pack(side="left", fill="x", expand=True, padx=(18, 0))
            self.v_stat = tk.StringVar(value="대기 중 – [검사 시작]을 누르세요.")
            ttk.Label(sf, textvariable=self.v_stat, style="Card.TLabel", font=self.f_bold).pack(anchor="w")
            self.pb = ttk.Progressbar(sf, mode="indeterminate")
            self.pb.pack(fill="x", pady=(4, 2))
            self.v_cur = tk.StringVar(value="")
            ttk.Label(sf, textvariable=self.v_cur, style="Sub.TLabel").pack(anchor="w")

            # 요약 칩
            chips = tk.Frame(body, bg=C["bg"])
            chips.pack(fill="x", pady=(10, 6))
            self.chip_vars = {}
            for key, label, bg, fg in ((3, "위험 상", C["hi_bg"], C["hi_fg"]), (2, "위험 중", C["mid_bg"], C["mid_fg"]),
                                       (1, "위험 하", C["lo_bg"], C["lo_fg"]), (-1, "검사불가", C["na_bg"], C["na_fg"])):
                f = tk.Frame(chips, bg=bg, padx=14, pady=6, cursor="hand2")
                f.pack(side="left", padx=(0, 8))
                v = tk.StringVar(value="0")
                self.chip_vars[key] = v
                a = tk.Label(f, text=label, bg=bg, fg=fg, font=self.f_small)
                a.pack(side="left")
                b = tk.Label(f, textvariable=v, bg=bg, fg=fg, font=(self.fam, 14, "bold"))
                b.pack(side="left", padx=(8, 0))
                for w in (f, a, b):
                    w.bind("<Button-1>", lambda e, k=key: self._quick_filter(k))

            # 필터
            flt = tk.Frame(chips, bg=C["bg"])
            flt.pack(side="right")
            tk.Label(flt, text="검색", bg=C["bg"], fg=C["sub"]).pack(side="left")
            self.v_search = tk.StringVar()
            e = ttk.Entry(flt, textvariable=self.v_search, width=24)
            e.pack(side="left", padx=(6, 10))
            self.v_search.trace_add("write", lambda *a: self._refilter())
            tk.Label(flt, text="위험도", bg=C["bg"], fg=C["sub"]).pack(side="left")
            self.v_rfilter = tk.StringVar(value="전체")
            cb = ttk.Combobox(flt, textvariable=self.v_rfilter, state="readonly", width=10,
                              values=["전체", "상", "중 이상", "하", "검사불가"])
            cb.pack(side="left", padx=(6, 10))
            cb.bind("<<ComboboxSelected>>", lambda e: self._refilter())
            tk.Label(flt, text="항목", bg=C["bg"], fg=C["sub"]).pack(side="left")
            self.v_tfilter = tk.StringVar(value="전체")
            cb2 = ttk.Combobox(flt, textvariable=self.v_tfilter, state="readonly", width=12,
                               values=["전체"] + [TYPE_LABEL[t] for t in TYPE_ORDER])
            cb2.pack(side="left", padx=(6, 10))
            cb2.bind("<<ComboboxSelected>>", lambda e: self._refilter())
            ttk.Button(flt, text="CSV 내보내기", command=self._export).pack(side="left")
            ttk.Button(flt, text="🗑 선택 삭제", style="Danger.TButton", command=self._delete_selected).pack(side="left", padx=(6, 0))

            # 결과 + 상세 (상하 분할)
            pw = ttk.PanedWindow(body, orient="vertical")
            pw.pack(fill="both", expand=True)
            tbl = ttk.Frame(pw, style="Card.TFrame")
            cols = [c[0] for c in self.COLS]
            self.tree = ttk.Treeview(tbl, columns=cols, show="headings", selectmode="extended")
            for key, label, w, anchor in self.COLS:
                self.tree.heading(key, text=label, command=lambda k=key: self._sort_by(k))
                self.tree.column(key, width=w, anchor=anchor, stretch=key in ("folder", "fname"))
            ys = ttk.Scrollbar(tbl, orient="vertical", command=self.tree.yview)
            xs = ttk.Scrollbar(tbl, orient="horizontal", command=self.tree.xview)
            self.tree.configure(yscrollcommand=ys.set, xscrollcommand=xs.set)
            self.tree.grid(row=0, column=0, sticky="nsew")
            ys.grid(row=0, column=1, sticky="ns")
            xs.grid(row=1, column=0, sticky="ew")
            tbl.rowconfigure(0, weight=1)
            tbl.columnconfigure(0, weight=1)
            self.tree.tag_configure("r3", background=C["hi_bg"], foreground=C["hi_fg"])
            self.tree.tag_configure("r2", background=C["mid_bg"], foreground=C["mid_fg"])
            self.tree.tag_configure("r1", background="white", foreground=C["text"])
            self.tree.tag_configure("r-1", background=C["na_bg"], foreground=C["na_fg"])
            self.tree.bind("<<TreeviewSelect>>", self._on_select)
            self.tree.bind("<Double-1>", self._on_double)
            self.tree.bind("<Button-3>", self._popup)
            self.tree.bind("<Return>", lambda e: self._open_detail_window())
            self.tree.bind("<Delete>", lambda e: self._delete_selected())
            self.tree.bind("<Control-a>", self._select_all)
            self.tree.bind("<Control-A>", self._select_all)
            pw.add(tbl, weight=4)

            det = ttk.Frame(pw, style="Card.TFrame", padding=(12, 8))
            ttk.Label(det, text="상세 정보 (마스킹)", style="Sec.TLabel").pack(anchor="w")
            self.txt = tk.Text(det, height=8, wrap="word", relief="flat", bg=C["card"], fg=C["text"],
                               font=(self.fam, 10), highlightthickness=0, padx=4, pady=4)
            self.txt.pack(fill="both", expand=True)
            self.txt.tag_configure("h", font=self.f_bold)
            self.txt.tag_configure("sub", foreground=C["sub"])
            self.txt.tag_configure("warn", foreground=C["hi_fg"])
            self.txt.configure(state="disabled")
            pw.add(det, weight=1)

            self.menu = tk.Menu(root, tearoff=0)
            self.menu.add_command(label="상세 보기 (검출 항목)", command=self._open_detail_window)
            self.menu.add_command(label="폴더 열기 (파일 위치)", command=self._open_folder)
            self.menu.add_command(label="파일 열기", command=self._open_file)
            self.menu.add_command(label="경로 복사", command=self._copy_path)
            self.menu.add_separator()
            self.menu.add_command(label="목록에서 숨기기", command=self._hide_selected)
            self.menu.add_command(label="선택 파일 삭제…", command=self._delete_selected)

            self.v_foot = tk.StringVar(value=self.FOOT)
            tk.Label(root, textvariable=self.v_foot, bg=C["bg"], fg=C["sub"], font=self.f_small, anchor="w").pack(fill="x", padx=16, pady=(0, 6))

        def _toggle_adv(self):
            if self.adv_open.get():
                self.adv.grid_remove()
                self.btn_adv.configure(text="고급 설정 ▾")
                self.adv_open.set(False)
            else:
                self.adv.grid(row=3, column=0, columnspan=4, sticky="ew", pady=(8, 0))
                self.btn_adv.configure(text="고급 설정 ▴")
                self.adv_open.set(True)

        # ── 대상 ──
        def _set_targets_all(self):
            self.v_targets.set("; ".join(list_fixed_drives(self.v_removable.get())))

        def _add_folder(self):
            d = filedialog.askdirectory(title="검사할 폴더 선택")
            if not d:
                return
            d = os.path.normpath(d)
            cur = [x.strip() for x in self.v_targets.get().split(";") if x.strip()]
            drives = set(list_fixed_drives(True))
            if all(c in drives for c in cur):  # '전체 PC' 상태였으면 교체
                cur = []
            if d not in cur:
                cur.append(d)
            self.v_targets.set("; ".join(cur))

        def _clear_cache(self):
            if messagebox.askyesno(APP_NAME, "검사 기록을 지우면 다음 검사는 모든 파일을 다시 읽습니다.\n초기화할까요?"):
                clear_cache()
                messagebox.showinfo(APP_NAME, "초기화했습니다.")

        # ── 실행 제어 ──
        def _mode_key(self):
            lab = self.v_mode.get()
            return next((k for k, m in LOAD_MODES.items() if m["label"] == lab), "low")

        def _start(self):
            targets = [x.strip() for x in self.v_targets.get().split(";") if x.strip()]
            bad = [t for t in targets if not os.path.isdir(t)]
            if not targets or bad:
                messagebox.showwarning(APP_NAME, "검사 대상 경로를 확인하세요.\n" + "\n".join(bad))
                return
            types = [t for t, v in self.v_types.items() if v.get()]
            if not types:
                messagebox.showwarning(APP_NAME, "검출 항목을 하나 이상 선택하세요.")
                return
            try:
                stop_after, maxmb = int(self.v_stop.get()), int(self.v_maxmb.get())
            except (tk.TclError, ValueError):
                messagebox.showwarning(APP_NAME, "숫자 옵션을 확인하세요.")
                return
            cfg = ScanConfig(targets, exts=self.v_exts.get(), include_noext=self.v_noext.get(),
                             excludes=self.t_ex.get("1.0", "end"), types=types, max_read_mb=maxmb,
                             stop_after=stop_after, mode=self._mode_key(), use_cache=self.v_cache.get())
            self.results.clear()
            self.iid_of.clear()
            self.tree.delete(*self.tree.get_children())
            self._show_detail(None)
            self._update_chips()
            self.q = queue.Queue()
            self.scanner = Scanner(cfg, self.q)
            self.scanner.start()
            self.btn_start.configure(state="disabled")
            self.btn_pause.configure(state="normal", text="⏸ 일시정지")
            self.btn_stop.configure(state="normal")
            self.pb.configure(mode="indeterminate", value=0)
            self.pb.start(12)
            self._tick()

        def _pause(self):
            sc = self.scanner
            if not sc:
                return
            if sc.paused:
                sc.resume()
                self.btn_pause.configure(text="⏸ 일시정지")
                self.pb.start(12)
            else:
                sc.pause()
                self.btn_pause.configure(text="▶ 계속")
                self.pb.stop()

        def _stop(self):
            if self.scanner:
                self.scanner.stop()
                self.btn_stop.configure(state="disabled")
                self.btn_pause.configure(state="disabled")
                self.v_stat.set("중지하는 중…")

        def _on_close(self):
            if self.scanner and not self.scanner.finished:
                if not messagebox.askyesno(APP_NAME, "검사가 진행 중입니다. 종료할까요?"):
                    return
                self.scanner.stop()
            self.root.destroy()

        # ── 진행 표시 ──
        @staticmethod
        def _fmt_elapsed(sec):
            sec = int(sec)
            return "%02d:%02d:%02d" % (sec // 3600, sec % 3600 // 60, sec % 60) if sec >= 3600 else "%02d:%02d" % (sec // 60, sec % 60)

        def _tick(self):
            sc = self.scanner
            if not sc:
                return
            s = sc.stats
            el = max(time.time() - sc.started, 0.001)
            done = s["scanned"] + s["cached"]
            state = "일시정지" if sc.paused else ("완료" if sc.finished else "검사 중")
            self.v_stat.set("%s · 파일 %s개 확인 (재사용 %s) · 검출 %s개 · %s · %.0f개/초"
                            % (state, format(done, ","), format(s["cached"], ","), format(s["found"], ","),
                               self._fmt_elapsed(el), done / el))
            cur = sc.current
            if len(cur) > 120:
                cur = cur[:50] + " … " + cur[-65:]
            self.v_cur.set("" if sc.finished else cur)
            if not sc.finished:
                self.root.after(400, self._tick)

        def _poll(self):
            n = 0
            try:
                while n < 400:
                    kind, r = self.q.get_nowait()
                    n += 1
                    if kind == "result":
                        self.results[r.path] = r
                        if self._match(r):
                            self._insert(r)
                        self.dirty = True
                    elif kind == "done":
                        self._finish()
            except queue.Empty:
                pass
            if self.dirty:
                self._update_chips()
                self.dirty = False
            self.root.after(120 if n else 250, self._poll)

        def _finish(self):
            sc = self.scanner
            self.pb.stop()
            self.pb.configure(mode="determinate", maximum=100, value=100)
            self.btn_start.configure(state="normal")
            self.btn_pause.configure(state="disabled", text="⏸ 일시정지")
            self.btn_stop.configure(state="disabled")
            self._tick()
            s = sc.stats
            tail = []
            if s["denied_dirs"]:
                tail.append("접근 불가 폴더 %s개" % format(s["denied_dirs"], ","))
            if s["errors"]:
                tail.append("검사불가 파일 %s개" % format(s["errors"], ","))
            self.v_cur.set(("완료. " + " · ".join(tail)) if tail else "완료.")
            self._sort_by(self.sort_col, keep=True)

        # ── 표 ──
        def _row_values(self, r):
            c = r.counts
            tot = "%d%s" % (r.total, "+" if r.truncated else "")
            return (RISK_TEXT[r.risk], os.path.basename(r.path), os.path.dirname(r.path),
                    self._fmt_size(r.size), time.strftime("%Y-%m-%d %H:%M", time.localtime(r.mtime)),
                    c["rrn"] or "", c["mobile"] or "", c["tel"] or "", c["address"] or "", c["name"] or "",
                    c["email"] or "", (c["card"] + c["license"]) or "", tot if not r.error else "-")

        @staticmethod
        def _fmt_size(n):
            for u in ("B", "KB", "MB", "GB"):
                if n < 1024 or u == "GB":
                    return ("%d %s" % (n, u)) if u == "B" else ("%.1f %s" % (n, u))
                n /= 1024.0

        def _insert(self, r, index="end"):
            iid = self.iid_of.get(r.path)
            vals = self._row_values(r)
            if iid and self.tree.exists(iid):
                self.tree.item(iid, values=vals, tags=("r%d" % r.risk,))
                return
            iid = self.tree.insert("", index, values=vals, tags=("r%d" % r.risk,))
            self.iid_of[r.path] = iid
            self.tree_path[iid] = r.path

        def _match(self, r):
            q = self.v_search.get().strip().lower()
            if q and q not in r.path.lower():
                return False
            rf = self.v_rfilter.get()
            if rf == "상" and r.risk != 3:
                return False
            if rf == "중 이상" and r.risk < 2:
                return False
            if rf == "하" and r.risk != 1:
                return False
            if rf == "검사불가" and r.risk != -1:
                return False
            tf = self.v_tfilter.get()
            if tf != "전체":
                t = next(k for k, v in TYPE_LABEL.items() if v == tf)
                if not r.counts.get(t):
                    return False
            return True

        def _sort_key(self, col):
            def size(r): return r.size
            m = {
                "risk": lambda r: (r.risk, r.total), "fname": lambda r: os.path.basename(r.path).lower(),
                "folder": lambda r: r.path.lower(), "size": size, "mtime": lambda r: r.mtime,
                "total": lambda r: (r.total, r.risk), "etc": lambda r: r.counts["card"] + r.counts["license"],
            }
            return m.get(col, lambda r, c=col: r.counts.get(c, 0))

        def _sort_by(self, col, keep=False):
            if not keep:
                self.sort_rev = (not self.sort_rev) if self.sort_col == col else col not in ("fname", "folder")
                self.sort_col = col
            for key, label, _, _ in self.COLS:
                arrow = (" ▼" if self.sort_rev else " ▲") if key == self.sort_col else ""
                self.tree.heading(key, text=label + arrow)
            self._refilter()

        def _refilter(self):
            sel = set(self._selected_paths())
            self.tree.delete(*self.tree.get_children())
            self.iid_of.clear()
            self.tree_path = {}
            rows = [r for r in self.results.values() if self._match(r)]
            rows.sort(key=self._sort_key(self.sort_col), reverse=self.sort_rev)
            for r in rows:
                self._insert(r)
            keep = [self.iid_of[p] for p in sel if p in self.iid_of]
            if keep:
                self.tree.selection_set(keep)
            self.v_foot.set("표시 %s개 / 전체 %s개 · %s" % (format(len(rows), ","), format(len(self.results), ","), self.FOOT))

        def _quick_filter(self, key):
            self.v_rfilter.set({3: "상", 2: "중 이상", 1: "하", -1: "검사불가"}[key])
            self._refilter()

        def _update_chips(self):
            cnt = {3: 0, 2: 0, 1: 0, -1: 0}
            for r in self.results.values():
                if r.risk in cnt:
                    cnt[r.risk] += 1
            for k, v in cnt.items():
                self.chip_vars[k].set(format(v, ","))

        # ── 상세 ──
        def _selected_paths(self):
            tp = getattr(self, "tree_path", {})
            return [tp[i] for i in self.tree.selection() if i in tp]

        def _on_select(self, e=None):
            ps = self._selected_paths()
            self._show_detail(self.results.get(ps[0]) if ps else None)

        def _show_detail(self, r):
            t = self.txt
            t.configure(state="normal")
            t.delete("1.0", "end")
            if r is None:
                t.insert("end", "목록에서 파일을 선택하면 검출 내용(마스킹)과 위치가 표시됩니다.", "sub")
            else:
                t.insert("end", r.path + "\n", "h")
                meta = "위험도 %s · %s · 수정 %s" % (RISK_TEXT[r.risk], self._fmt_size(r.size),
                                                  time.strftime("%Y-%m-%d %H:%M", time.localtime(r.mtime)))
                if r.enc:
                    meta += " · " + r.enc
                t.insert("end", meta + "\n", "sub")
                if r.error:
                    t.insert("end", "검사불가: %s\n" % r.error, "warn")
                if r.truncated:
                    t.insert("end", "빠른 판정: 설정 건수에 도달해 나머지는 생략했습니다 (실제 건수는 더 많음).\n", "warn")
                if r.partial:
                    t.insert("end", "파일이 커서 앞부분만 검사했습니다.\n", "warn")
                for typ in TYPE_ORDER:
                    n = r.counts.get(typ, 0)
                    if not n:
                        continue
                    smp = r.samples.get(typ, [])
                    ex = ",  ".join("%s (%s)" % (v, loc) for v, loc in smp[:3])
                    t.insert("end", "• %s %s건  " % (TYPE_LABEL[typ], format(n, ",")), "h")
                    t.insert("end", ex + (" …" if len(smp) > 3 else "") + "\n")
                t.insert("end", "더블클릭하면 검출 항목을 창으로 자세히 볼 수 있습니다.", "sub")
            t.configure(state="disabled")

        # ── 상세 창 ──
        def _on_double(self, e):
            if self.tree.identify_region(e.x, e.y) == "heading":
                return
            iid = self.tree.identify_row(e.y)
            if iid:
                self.tree.selection_set(iid)
                self._open_detail_window()
            return "break"

        def _select_all(self, e=None):
            self.tree.selection_set(self.tree.get_children())
            return "break"

        def _open_detail_window(self):
            ps = self._selected_paths()
            r = self.results.get(ps[0]) if ps else None
            if r is None:
                return
            old = getattr(self, "detail_win", None)
            if old is not None and old.winfo_exists():
                old.destroy()
            w = tk.Toplevel(self.root)
            self.detail_win = w
            w.title("검출 항목 – %s" % os.path.basename(r.path))
            w.geometry("820x600+%d+%d" % (self.root.winfo_rootx() + 60, self.root.winfo_rooty() + 40))
            w.minsize(640, 420)
            w.configure(bg=C["bg"])
            w.transient(self.root)
            w.bind("<Escape>", lambda e: w.destroy())

            risk_c = {3: (C["hi_bg"], C["hi_fg"]), 2: (C["mid_bg"], C["mid_fg"]),
                      1: (C["lo_bg"], C["lo_fg"])}.get(r.risk, (C["na_bg"], C["na_fg"]))
            top = tk.Frame(w, bg=risk_c[0], padx=16, pady=10)
            top.pack(fill="x")
            tk.Label(top, text="위험 " + RISK_TEXT[r.risk], bg=risk_c[0], fg=risk_c[1],
                     font=(self.fam, 13, "bold")).pack(side="left")
            tk.Label(top, text="  %s · 수정 %s%s" % (self._fmt_size(r.size),
                     time.strftime("%Y-%m-%d %H:%M", time.localtime(r.mtime)), (" · " + r.enc) if r.enc else ""),
                     bg=risk_c[0], fg=risk_c[1], font=self.f_small).pack(side="left", pady=(3, 0))

            body = tk.Frame(w, bg=C["bg"], padx=14, pady=10)
            body.pack(fill="both", expand=True)
            w._pv = pv = tk.StringVar(value=r.path)   # 참조 유지 (안 하면 경로 칸이 비어 보임)
            pe = ttk.Entry(body, textvariable=pv, state="readonly", font=(self.fam, 10))
            pe.pack(fill="x")
            notes = []
            if r.error:
                notes.append("검사불가: " + r.error)
            if r.truncated:
                notes.append("빠른 판정으로 일부만 셌습니다 (실제 건수는 더 많음)")
            if r.partial:
                notes.append("파일이 커서 앞부분만 검사했습니다")
            if notes:
                tk.Label(body, text=" / ".join(notes), bg=C["bg"], fg=C["hi_fg"], font=self.f_small,
                         anchor="w").pack(fill="x", pady=(6, 0))

            # 유형별 건수 요약
            chips = tk.Frame(body, bg=C["bg"])
            chips.pack(fill="x", pady=(10, 6))
            for typ in TYPE_ORDER:
                n = r.counts.get(typ, 0)
                if n:
                    tk.Label(chips, text="%s %s%s" % (TYPE_LABEL[typ], format(n, ","), "+" if r.truncated else ""),
                             bg=C["card"], fg=C["text"], font=self.f_bold, padx=10, pady=4,
                             relief="solid", bd=1).pack(side="left", padx=(0, 6))

            # 검출 항목 목록 (유형별 그룹, 마스킹)
            tf = ttk.Frame(body)
            tf.pack(fill="both", expand=True)
            tv = ttk.Treeview(tf, columns=("val", "loc"), show="tree headings", selectmode="extended")
            tv.heading("#0", text="항목")
            tv.heading("val", text="검출 값 (마스킹)")
            tv.heading("loc", text="위치")
            tv.column("#0", width=230, stretch=False)
            tv.column("val", width=360)
            tv.column("loc", width=150, anchor="center")
            ys = ttk.Scrollbar(tf, orient="vertical", command=tv.yview)
            tv.configure(yscrollcommand=ys.set)
            tv.pack(side="left", fill="both", expand=True)
            ys.pack(side="right", fill="y")
            shown = 0
            for typ in TYPE_ORDER:
                n = r.counts.get(typ, 0)
                smp = r.samples.get(typ, [])
                if not n:
                    continue
                more = " · 예시 %d" % len(smp) if n > len(smp) else ""
                parent = tv.insert("", "end", text="%s %s건%s" % (TYPE_LABEL[typ], format(n, ","), more), open=True)
                for v, loc in smp:
                    tv.insert(parent, "end", text="", values=(v, loc))
                    shown += 1
            if not shown and not r.error:
                tv.insert("", "end", text="(예시 없음)")

            def copy_rows(e=None):
                lines = []
                for iid in tv.selection():
                    vals = tv.item(iid, "values")
                    if vals:
                        lines.append("\t".join(vals))
                if lines:
                    w.clipboard_clear()
                    w.clipboard_append("\n".join(lines))
                return "break"
            tv.bind("<Control-c>", copy_rows)
            tv.bind("<Control-C>", copy_rows)
            tk.Label(body, text="※ 값은 마스킹되어 표시됩니다. 원본은 [파일 열기]로 위치(줄·행)를 찾아 확인하세요. "
                                "유형별 최대 %d개 예시." % MAX_SAMPLES,
                     bg=C["bg"], fg=C["sub"], font=self.f_small, anchor="w").pack(fill="x", pady=(6, 0))

            btns = tk.Frame(w, bg=C["bg"], padx=14, pady=10)
            btns.pack(fill="x")
            ttk.Button(btns, text="파일 위치 열기", command=self._open_folder).pack(side="left")
            ttk.Button(btns, text="파일 열기", command=self._open_file).pack(side="left", padx=6)
            ttk.Button(btns, text="닫기", command=w.destroy).pack(side="right")
            ttk.Button(btns, text="🗑 이 파일 삭제…", style="Danger.TButton",
                       command=lambda: self._delete_paths([r.path], parent=w)).pack(side="right", padx=6)
            w.focus_set()

        # ── 삭제 ──
        def _delete_selected(self):
            ps = self._selected_paths()
            if not ps:
                messagebox.showinfo(APP_NAME, "삭제할 파일을 목록에서 선택하세요.\n(Ctrl/Shift+클릭으로 여러 개, Ctrl+A로 전체 선택)")
                return
            self._delete_paths(ps)

        def _delete_paths(self, paths, parent=None):
            parent = parent or self.root
            paths = [p for p in paths if p in self.results]
            if not paths:
                return
            total = sum(self.results[p].size for p in paths)
            dlg = tk.Toplevel(parent)
            dlg.title("파일 삭제")
            dlg.configure(bg=C["card"])
            dlg.transient(parent)
            dlg.resizable(False, False)
            fr = tk.Frame(dlg, bg=C["card"], padx=18, pady=14)
            fr.pack(fill="both", expand=True)
            tk.Label(fr, text="선택한 파일 %d개 (%s)를 삭제합니다." % (len(paths), self._fmt_size(total)),
                     bg=C["card"], fg=C["text"], font=self.f_bold, anchor="w").pack(fill="x")
            lb = tk.Listbox(fr, height=min(10, len(paths)), width=90, font=self.f_small, relief="solid", bd=1,
                            activestyle="none", highlightthickness=0)
            for p in paths[:200]:
                lb.insert("end", p)
            if len(paths) > 200:
                lb.insert("end", "… 외 %d개" % (len(paths) - 200))
            lb.pack(fill="x", pady=(8, 10))
            has_trash = trash_available()
            mode = tk.StringVar(value="trash" if has_trash else "wipe")
            rb1 = ttk.Radiobutton(fr, text="휴지통으로 이동 (복구 가능)", value="trash", variable=mode,
                                  style="Card.TRadiobutton")
            rb1.pack(anchor="w")
            if not has_trash:
                rb1.state(["disabled"])
            ttk.Radiobutton(fr, text="완전 삭제 (0으로 덮어쓴 뒤 삭제 · 복구 불가)", value="wipe", variable=mode,
                            style="Card.TRadiobutton").pack(anchor="w", pady=(2, 0))
            tk.Label(fr, text="※ 휴지통으로 옮긴 파일은 휴지통을 비워야 PC에서 사라집니다.",
                     bg=C["card"], fg=C["sub"], font=self.f_small, anchor="w").pack(fill="x", pady=(8, 0))
            res = {"go": False}

            def go():
                if mode.get() == "wipe" and not messagebox.askyesno(
                        APP_NAME, "%d개 파일을 완전 삭제합니다.\n되돌릴 수 없습니다. 계속할까요?" % len(paths), parent=dlg):
                    return
                res["go"] = True
                dlg.destroy()
            bf = tk.Frame(fr, bg=C["card"])
            bf.pack(fill="x", pady=(12, 0))
            ttk.Button(bf, text="취소", command=dlg.destroy).pack(side="right")
            ttk.Button(bf, text="삭제", style="Danger.TButton", command=go).pack(side="right", padx=6)
            dlg.bind("<Escape>", lambda e: dlg.destroy())
            dlg.update_idletasks()
            x = parent.winfo_rootx() + max((parent.winfo_width() - dlg.winfo_width()) // 2, 0)
            y = parent.winfo_rooty() + max((parent.winfo_height() - dlg.winfo_height()) // 3, 0)
            dlg.geometry("+%d+%d" % (x, y))
            dlg.grab_set()
            dlg.wait_window()
            if not res["go"]:
                return
            self._do_delete(paths, mode.get(), parent)

        def _do_delete(self, paths, method, parent):
            ok, fail, log = [], [], []
            label = "휴지통" if method == "trash" else "완전삭제"
            for i, p in enumerate(paths, 1):
                self.v_cur.set("삭제 중 %d/%d … %s" % (i, len(paths), p[-80:]))
                self.root.update_idletasks()
                size = self.results[p].size if p in self.results else 0
                try:
                    if not os.path.exists(p):
                        raise OSError("이미 없음")
                    if method == "trash":
                        move_to_trash(p)
                    else:
                        wipe_delete(p)
                    ok.append(p)
                    log.append((label, p, size, "OK"))
                except Exception as ex:
                    msg = str(ex)
                    if isinstance(ex, PermissionError):
                        msg = "권한 없음 또는 다른 프로그램이 사용 중"
                    if msg == "이미 없음":
                        ok.append(p)
                    fail.append((p, msg))
                    log.append((label, p, size, "FAIL: " + msg))
            log_path = log_deletion(log)
            for p in ok:
                self.results.pop(p, None)
            w = getattr(self, "detail_win", None)
            if w is not None and w.winfo_exists() and any(p in ok for p in paths):
                w.destroy()
            self._refilter()
            self._update_chips()
            self._show_detail(None)
            done = len([p for p in ok if p not in dict(fail)])
            self.v_cur.set("%s %d개 삭제 완료%s" % (label, done, (" · 실패 %d개" % len(fail)) if fail else ""))
            msg = "%s: %d개 삭제했습니다." % (label, done)
            if fail:
                msg += "\n\n실패 %d개:\n" % len(fail) + "\n".join("%s (%s)" % (p, m) for p, m in fail[:10])
                if len(fail) > 10:
                    msg += "\n… 외 %d개" % (len(fail) - 10)
            msg += "\n\n삭제 기록: %s" % log_path
            (messagebox.showwarning if fail else messagebox.showinfo)(APP_NAME, msg, parent=self.root)

        # ── 동작 ──
        def _popup(self, e):
            iid = self.tree.identify_row(e.y)
            if iid:
                if iid not in self.tree.selection():
                    self.tree.selection_set(iid)
                self.menu.tk_popup(e.x_root, e.y_root)

        def _open_folder(self):
            ps = self._selected_paths()
            if not ps:
                return
            p = ps[0]
            try:
                if IS_WIN:
                    subprocess.Popen(["explorer", "/select,", os.path.normpath(p)])
                elif sys.platform == "darwin":
                    subprocess.Popen(["open", "-R", p])
                else:
                    subprocess.Popen(["xdg-open", os.path.dirname(p)])
            except Exception as ex:
                messagebox.showerror(APP_NAME, str(ex))

        def _open_file(self):
            ps = self._selected_paths()
            if not ps:
                return
            try:
                if IS_WIN:
                    os.startfile(ps[0])  # type: ignore[attr-defined]
                else:
                    subprocess.Popen(["xdg-open", ps[0]])
            except Exception as ex:
                messagebox.showerror(APP_NAME, str(ex))

        def _copy_path(self):
            ps = self._selected_paths()
            if ps:
                self.root.clipboard_clear()
                self.root.clipboard_append("\n".join(ps))

        def _hide_selected(self):
            for p in self._selected_paths():
                self.results.pop(p, None)
            self._refilter()
            self._update_chips()
            self._show_detail(None)

        def _export(self):
            rows = [r for r in self.results.values() if self._match(r)]
            if not rows:
                messagebox.showinfo(APP_NAME, "내보낼 결과가 없습니다.")
                return
            rows.sort(key=self._sort_key(self.sort_col), reverse=self.sort_rev)
            fn = filedialog.asksaveasfilename(title="결과 저장", defaultextension=".csv",
                                              initialfile="개인정보검출결과_%s.csv" % time.strftime("%Y%m%d_%H%M"),
                                              filetypes=[("CSV (엑셀에서 열림)", "*.csv")])
            if not fn:
                return
            export_csv(rows, fn)
            messagebox.showinfo(APP_NAME, "%d건 저장했습니다.\n(개인정보 값은 마스킹되어 저장됩니다)" % len(rows))

    root = tk.Tk()
    root._pii_app = App(root)
    root.mainloop()


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--cli":
        run_cli(sys.argv[2:])
    else:
        run_gui()
