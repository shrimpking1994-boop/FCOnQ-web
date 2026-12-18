"""
FC온라인 선수 카드 웹 애플리케이션
Flask + PostgreSQL
"""

from flask import Flask, render_template, request, jsonify, redirect, url_for, session, Response, abort, make_response
import base64
from functools import wraps
from authlib.integrations.flask_client import OAuth
import os
from datetime import datetime, timedelta
from dotenv import load_dotenv  # ← 추가!
import psycopg2
from psycopg2.extras import RealDictCursor, execute_values
import json
import pytz
import urllib.request
import urllib.parse
import urllib.error
import hashlib
import re
import nh3  # 커뮤니티 글 HTML 정화 (requirements.txt에 nh3 추가 필요)

# .env 파일 로드  # ← 추가!
load_dotenv()       # ← 추가!

app = Flask(__name__)

# Flask 세션 설정 (OAuth에 필요)
app.secret_key = os.getenv('SECRET_KEY')
app.config['SESSION_COOKIE_SECURE'] = True  # HTTPS only
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(days=7)
# 요청 크기 상한 10MB (가장 큰 글이 약 1MB · 2026-12 기준, 사진은 에디터가 1200px JPEG로 압축)
app.config['MAX_CONTENT_LENGTH'] = 10 * 1024 * 1024

@app.after_request
def add_security_headers(resp):
    """브라우저 기본 보안 설정 (모든 응답)"""
    resp.headers.setdefault('X-Content-Type-Options', 'nosniff')     # 파일 형식 추측 금지
    resp.headers.setdefault('X-Frame-Options', 'SAMEORIGIN')         # 다른 사이트가 우리 화면을 몰래 끼워 넣기 금지
    resp.headers.setdefault('Referrer-Policy', 'strict-origin-when-cross-origin')
    return resp


@app.errorhandler(413)
def request_too_large(e):
    """10MB 넘는 요청: API는 JSON, 글쓰기 등 화면은 알림 후 뒤로"""
    msg = '내용이 너무 커요. 사진 수를 줄여서 다시 시도해주세요.'
    if request.path.startswith('/api/') or request.is_json:
        return jsonify({'success': False, 'message': msg}), 413
    return Response(f"<script>alert({json.dumps(msg)});history.back();</script>", 413, mimetype='text/html')

# OAuth 설정
oauth = OAuth(app)
google = oauth.register(
    name='google',
    client_id=os.getenv('GOOGLE_CLIENT_ID'),
    client_secret=os.getenv('GOOGLE_CLIENT_SECRET'),
    server_metadata_url='https://accounts.google.com/.well-known/openid-configuration',
    client_kwargs={
        'scope': 'openid email profile'
    }
)

# DB 연결 설정
DB_CONFIG = {
    "host": os.getenv('DB_HOST'),
    "database": os.getenv('DB_NAME'),
    "user": os.getenv('DB_USER'),
    "password": os.getenv('DB_PASSWORD'),
    "connect_timeout": 10,
    "options": "-c statement_timeout=20000"
}

# IP 해싱 함수
def hash_ip(ip_address):
    """IP 주소를 해시 처리 (개인정보 보호)"""
    secret = os.getenv('IP_HASH_SECRET', 'fconline_secret_key_2025')
    return hashlib.sha256(f"{ip_address}{secret}".encode()).hexdigest()

def format_ip_display(ip):
    """IP를 디시인사이드 스타일로 표시 (앞부분만)"""
    if not ip:
        return ''
    
    if '.' in ip:
        parts = ip.split('.')
        if len(parts) >= 2:
            return f"({parts[0]}.{parts[1]})"
    
    return f"({ip[:8]})"

def hash_password(password):
    """비밀번호를 해시 처리"""
    if not password:
        return None
    import hashlib
    return hashlib.sha256(password.encode()).hexdigest()

_PW_FAILS = {}            # IP → 최근 비밀번호 실패 시각들
PW_FAIL_LIMIT = 5         # 10분에 5번 틀리면
PW_FAIL_WINDOW = 600      # 10분 동안 시도 막음

def verify_password(password, password_hash):
    """비밀번호 검증 (비회원 글·댓글·후기 삭제/수정용) — 같은 IP가 10분에 5번 틀리면 잠시 막음"""
    ip = get_client_ip()
    now = time.time()
    fails = [t for t in _PW_FAILS.get(ip, []) if now - t < PW_FAIL_WINDOW]
    if len(fails) >= PW_FAIL_LIMIT:
        _PW_FAILS[ip] = fails
        msg = '비밀번호를 여러 번 틀렸어요. 10분 뒤에 다시 시도해주세요.'
        if request.path.endswith('/edit/auth'):
            abort(Response(f"<script>alert({json.dumps(msg)});history.back();</script>", 429, mimetype='text/html'))
        abort(make_response(jsonify({'success': False, 'message': msg}), 429))
    ok = bool(password and password_hash) and hash_password(password) == password_hash
    if ok:
        _PW_FAILS.pop(ip, None)
    else:
        fails.append(now)
        _PW_FAILS[ip] = fails
        if len(_PW_FAILS) > 5000:   # 메모리 보호: 오래된 IP 정리
            for k in [k for k, v in _PW_FAILS.items() if not v or now - v[-1] >= PW_FAIL_WINDOW]:
                _PW_FAILS.pop(k, None)
    return ok

def admin_required(f):
    """관리자 권한 확인 데코레이터"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if session.get('user_role') != 'admin':
            return jsonify({'success': False, 'message': '관리자 권한이 필요합니다'}), 403
        return f(*args, **kwargs)
    return decorated_function


# ===== 비회원 도배 방지 + IP 차단 =====
from collections import defaultdict, deque
import time
import threading

def get_client_ip():
    """실제 접속자 IP (Cloudflare 헤더 우선, 없으면 X-Forwarded-For 첫 번째)"""
    ip = request.headers.get('CF-Connecting-IP')
    if not ip:
        ip = request.headers.get('X-Forwarded-For', request.remote_addr or '').split(',')[0]
    return (ip or '').strip()

def is_ip_banned(ip):
    if not ip:
        return False
    conn = get_db_connection()
    try:
        cur = conn.cursor()
        cur.execute("SELECT 1 FROM community.banned_ips WHERE ip = %s LIMIT 1", (ip,))
        return cur.fetchone() is not None
    finally:
        conn.close()

_WRITE_LOG = defaultdict(deque)
WRITE_LIMITS = {'post': 2, 'comment': 3, 'review': 3}  # 1분당 최대 작성 수 (비회원)

def is_rate_limited(ip, kind):
    now = time.time()
    q = _WRITE_LOG[(ip, kind)]
    while q and now - q[0] > 60:
        q.popleft()
    if len(q) >= WRITE_LIMITS.get(kind, 3):
        return True
    q.append(now)
    return False

def anon_write_block(kind):
    """비회원 작성 제한 확인: 막아야 하면 안내 응답, 아니면 None"""
    if 'user_id' in session:
        return None
    ip = get_client_ip()
    if is_ip_banned(ip):
        msg = '작성이 제한된 사용자입니다.'
    elif is_rate_limited(ip, kind):
        msg = '너무 빠르게 작성하고 있어요. 잠시 후 다시 시도해주세요.'
    else:
        return None
    return Response(f"<script>alert({json.dumps(msg)});history.back();</script>", mimetype='text/html')

@app.route('/.well-known/assetlinks.json')
def assetlinks():
    return app.send_static_file('.well-known/assetlinks.json')

@app.route('/privacy')
def privacy():
    return render_template('privacy.html')


@app.route('/ads.txt')
def ads_txt():
    return ("google.com, pub-7405651133449844, DIRECT, f08c47fec0942fa0\n",
            200, {'Content-Type': 'text/plain; charset=utf-8'})
    
@app.route('/robots.txt')
def robots_txt():
    """검색엔진 안내 파일: 전체 허용 + 검색에 나올 필요 없는 페이지만 제외 + 사이트맵 위치"""
    lines = [
        "User-agent: *",
        "Allow: /",
        "Disallow: /login",
        "Disallow: /logout",
        "Disallow: /test",
        "Disallow: /community/write",
        "Disallow: /community/post/*/edit",
        "",
        "Sitemap: https://fconq.com/sitemap.xml",
    ]
    return ("\n".join(lines) + "\n", 200, {'Content-Type': 'text/plain; charset=utf-8'})    

@app.route('/terms')
def terms():
    return render_template('terms.html')


@app.context_processor
def inject_current_year():
    """모든 페이지에서 쓸 수 있는 현재 연도 (푸터 저작권 표시용)"""
    return {'current_year': datetime.now(pytz.timezone('Asia/Seoul')).year}


# ── 새 미페 목록 ─────────────────────────────────────────────
# 넥슨이 일부 카드에만 '카드 전용 새 미페'(p{spid}_26.png)를 올림. 공식 주소(p{spid}.png)는 옛 사진 그대로라
# 크롤러가 DB에 저장한 주소에서 그런 카드만 골라 {spid: '_26'} 형태로 모든 페이지에 넘김 → JS fcoFace(spid)가 사용
_new_face_cache = {'at': None, 'map': {}}


@app.context_processor
def inject_new_faces():
    now = datetime.now()
    if _new_face_cache['at'] is None or (now - _new_face_cache['at']).total_seconds() > 1800:
        _new_face_cache['at'] = now   # 실패해도 30분은 다시 묻지 않음 (DB 부담 방지)
        conn = None
        try:
            conn = get_db_connection()
            cur = conn.cursor()
            cur.execute("""
                SELECT spid, substring(full_data->'image_info'->>'mini_faceon' from '/p[0-9]+(_[0-9]+)\\.png') AS suffix
                FROM player_cards
                WHERE full_data->'image_info'->>'mini_faceon' ~ ('/p' || spid::text || '_[0-9]+\\.png')
            """)
            _new_face_cache['map'] = {str(r['spid']): r['suffix'] for r in cur.fetchall() if r['suffix']}
        except Exception as e:
            print(f"새 미페 목록 조회 실패: {e}")
        finally:
            if conn:
                conn.close()
    return {'new_faces': _new_face_cache['map']}

@app.route('/delete-account')
def delete_account():
    return render_template('delete_account.html')

@app.route('/service_worker.js')
def service_worker():
    return app.send_static_file('service_worker.js'), 200, {'Content-Type': 'application/javascript'}

# ── 사이트맵 (검색엔진용 페이지 목록) ─────────────────────────────
# sitemap.xml 은 목차(인덱스)이고, 실제 주소는 여러 파일로 나눠서 제공
#   /sitemap-pages.xml       : 주요 페이지
#   /sitemap-cards-1.xml ... : 선수 카드 (파일당 SITEMAP_CARD_CHUNK 개, 구글 제한 5만 개)
#   /sitemap-community.xml   : 커뮤니티 글
SITE_URL = 'https://fconq.com'
SITEMAP_CARD_CHUNK = 40000
SITEMAP_PAGES = ['/', '/search', '/tierlist', '/squad_maker', '/community', '/utility',
                 '/fee_calculator', '/club_value', '/miniface_search', '/teamcolor_search', '/user_search', '/terms', '/privacy']
_sitemap_cache = {}   # {이름: (만든 시각, xml)}


def _sitemap_cached(name, builder, hours=6):
    """사이트맵은 몇 시간에 한 번만 새로 만들고 그 사이에는 저장해 둔 것을 돌려줌 (DB 부담 줄이기)"""
    from flask import Response
    now = datetime.now()
    hit = _sitemap_cache.get(name)
    if hit and (now - hit[0]).total_seconds() < hours * 3600:
        xml = hit[1]
    else:
        xml = builder()
        _sitemap_cache[name] = (now, xml)
    return Response(xml, mimetype='application/xml')


def _urlset(entries):
    """entries: [(경로, lastmod 날짜 또는 None)]"""
    out = ['<?xml version="1.0" encoding="UTF-8"?>',
           '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">']
    for path, lastmod in entries:
        out.append(f'<url><loc>{SITE_URL}{path}</loc>'
                   + (f'<lastmod>{lastmod.strftime("%Y-%m-%d")}</lastmod>' if lastmod else '')
                   + '</url>')
    out.append('</urlset>')
    return '\n'.join(out)


def _card_count():
    conn = get_db_connection()
    try:
        cur = conn.cursor()
        cur.execute("SELECT COUNT(*) AS n FROM player_cards")
        return cur.fetchone()['n']
    finally:
        conn.close()


@app.route('/sitemap.xml')
def sitemap():
    """사이트맵 목차"""
    def build():
        chunks = max((_card_count() + SITEMAP_CARD_CHUNK - 1) // SITEMAP_CARD_CHUNK, 1)
        today = datetime.now(pytz.timezone('Asia/Seoul')).strftime('%Y-%m-%d')
        files = ['/sitemap-pages.xml'] + [f'/sitemap-cards-{i}.xml' for i in range(1, chunks + 1)] \
                + ['/sitemap-community.xml']
        out = ['<?xml version="1.0" encoding="UTF-8"?>',
               '<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">']
        for f in files:
            out.append(f'<sitemap><loc>{SITE_URL}{f}</loc><lastmod>{today}</lastmod></sitemap>')
        out.append('</sitemapindex>')
        return '\n'.join(out)
    return _sitemap_cached('index', build)


@app.route('/sitemap-pages.xml')
def sitemap_pages():
    """주요 페이지"""
    return _sitemap_cached('pages', lambda: _urlset([(p, None) for p in SITEMAP_PAGES]))


@app.route('/sitemap-cards-<int:num>.xml')
def sitemap_cards(num):
    """선수 카드 페이지 (묶음 번호별)"""
    if num < 1:
        return "Not Found", 404

    def build():
        conn = get_db_connection()
        try:
            cur = conn.cursor()
            cur.execute("SELECT spid FROM player_cards ORDER BY spid LIMIT %s OFFSET %s",
                        (SITEMAP_CARD_CHUNK, (num - 1) * SITEMAP_CARD_CHUNK))
            rows = cur.fetchall()
        finally:
            conn.close()
        return _urlset([(f"/card/{r['spid']}", None) for r in rows])
    return _sitemap_cached(f'cards-{num}', build)


@app.route('/sitemap-community.xml')
def sitemap_community():
    """커뮤니티 글 (삭제된 글 제외, 최근 글 위주 최대 4만 개)"""
    def build():
        conn = get_db_connection()
        try:
            cur = conn.cursor()
            cur.execute("""
                SELECT id, created_at FROM community.posts
                WHERE is_deleted = false
                ORDER BY id DESC
                LIMIT 40000
            """)
            rows = cur.fetchall()
        finally:
            conn.close()
        return _urlset([(f"/community/post/{r['id']}", r['created_at']) for r in rows])
    return _sitemap_cached('community', build)


# 시즌 정렬 순서 (공식 홈페이지 기준)
SEASON_ORDER = [
    100, 110, 101, 113, 114, 111, 881, 878, 877, 867, 596, 864, 863, 862, 861, 852, 851, 848, 868, 894, 850, 846, 845, 849, 840,
    839, 836, 829, 828, 827, 885, 826, 886, 825, 821, 815, 818,
    814, 813, 802, 801, 290, 291, 289, 283, 284, 272,
    273, 274, 270, 268, 265, 264, 858, 895, 835, 811, 281, 261,
    256, 252, 251, 253, 249, 246, 237, 231, 233, 254,
    236, 804, 276, 262, 238, 219, 218, 217, 216, 214,
    213, 210, 207, 206, 202, 201, 854, 855, 831, 832, 807, 808,
    278, 279, 258, 259, 240, 241, 220, 222, 211, 212,
    866, 844, 820, 287, 267, 250, 230, 215, 856, 834, 810, 280,
    260, 242, 221, 234, 225, 806, 293, 294, 295, 298,
    297, 247, 518, 516, 514, 512, 510, 507, 504, 883, 853, 830, 805,
    277, 257, 239, 519, 517, 515, 513, 511, 508, 506, 503, 502,
    501, 500, 300, 325, 324, 323, 322, 321, 320, 319, 318, 317,
    812, 879, 884
]

STAT_NAMES = [
    "속력", "가속력", "골 결정력", "슛 파워", "중거리 슛", "위치 선정", "발리슛",
    "페널티 킥", "짧은 패스", "시야", "크로스", "긴 패스", "프리킥", "커브",
    "드리블", "볼 컨트롤", "민첩성", "밸런스", "반응 속도", "대인 수비", "태클",
    "가로채기", "헤더", "슬라이딩 태클", "몸싸움", "스태미너", "적극성", "점프", "침착성",
    "GK 다이빙", "GK 핸들링", "GK 킥", "GK 반응속도", "GK 위치 선정"
]

def get_db_connection():
    """DB 연결 생성"""
    conn = psycopg2.connect(**DB_CONFIG, cursor_factory=RealDictCursor)
    return conn

def build_search_conditions(player_names, selected_seasons, selected_positions, min_ovr, max_ovr,
                            min_salary, max_salary, preferred_foot, weak_foot_min, min_height, max_height,
                            min_weight, max_weight, selected_body_types, selected_traits, nation_team_color,
                            club_team_color_1, club_team_color_2, trait_team_color, has_new_trait=False,
                            new_trait_list=None, normal_trait_list=None):
    """검색 조건 SQL 문자열과 파라미터 생성 (재사용 가능)"""
    conditions = ""
    params = []
    
    # 선수 이름
    if player_names:
        name_conditions = []
        for name in player_names:
            name_conditions.append("player_name ILIKE %s")
            params.append(f'%{name}%')
        conditions += f" AND ({' OR '.join(name_conditions)})"
    
    # 시즌 필터링 (선택된 경우만)
    if selected_seasons:
        season_conditions = []
        for season_id in selected_seasons:
            season_conditions.append("LEFT(spid::text, 3) = %s")
            params.append(str(season_id))
        conditions += f" AND ({' OR '.join(season_conditions)})"
    # 시즌 미선택 시 조건 추가 안 함 (전체 검색)    
    
    # 포지션 필터링
    if selected_positions:
        position_conditions = []
        for pos in selected_positions:
            position_conditions.append("""
                EXISTS (
                    SELECT 1 
                    FROM jsonb_array_elements(
                        player_cards.full_data->'stats_info'->'main_overall'->'preferred_positions'             
                    ) AS pp
                    WHERE pp->>'position' = %s
                )
            """)
            params.append(pos)
        conditions += f" AND ({' OR '.join(position_conditions)})"
    
    # 오버롤
    if min_ovr:
        conditions += " AND overall >= %s"
        params.append(int(min_ovr))
    if max_ovr:
        conditions += " AND overall <= %s"
        params.append(int(max_ovr))
    
    # 급여
    if min_salary:
        conditions += " AND CAST(player_cards.full_data->'game_info'->>'salary' AS INTEGER) >= %s"
        params.append(int(min_salary))
    if max_salary:
        conditions += " AND CAST(player_cards.full_data->'game_info'->>'salary' AS INTEGER) <= %s"
        params.append(int(max_salary))
    
    # 주발
    if preferred_foot:
        if preferred_foot == 'left':
            conditions += " AND player_cards.full_data->'game_info'->>'preferred_foot' ILIKE %s"
            params.append('%L%')
        elif preferred_foot == 'right':
            conditions += " AND player_cards.full_data->'game_info'->>'preferred_foot' ILIKE %s"
            params.append('%R%')
    
    # 약발
    if weak_foot_min:
        conditions += """ AND (
            SELECT CAST(NULLIF(regexp_replace(
                player_cards.full_data->'game_info'->>'weak_foot', 
                '[^0-9]', '', 'g'
            ), '') AS INTEGER)
        ) >= %s"""
        params.append(int(weak_foot_min))
    
    # 키
    if min_height:
        conditions += """ AND CAST(NULLIF(regexp_replace(
            player_cards.full_data->'basic_info'->>'height', 
            '[^0-9]', '', 'g'
        ), '') AS INTEGER) >= %s"""
        params.append(int(min_height))
    if max_height:
        conditions += """ AND CAST(NULLIF(regexp_replace(
            player_cards.full_data->'basic_info'->>'height', 
            '[^0-9]', '', 'g'
        ), '') AS INTEGER) <= %s"""
        params.append(int(max_height))
    
    # 몸무게
    if min_weight:
        conditions += """ AND CAST(NULLIF(regexp_replace(
            player_cards.full_data->'basic_info'->>'weight', 
            '[^0-9]', '', 'g'
        ), '') AS INTEGER) >= %s"""
        params.append(int(min_weight))
    if max_weight:
        conditions += """ AND CAST(NULLIF(regexp_replace(
            player_cards.full_data->'basic_info'->>'weight', 
            '[^0-9]', '', 'g'
        ), '') AS INTEGER) <= %s"""
        params.append(int(max_weight))
    
    # 체형
    if selected_body_types:
        body_type_conditions = []
        for body_type in selected_body_types:
            body_type_conditions.append("player_cards.full_data->'basic_info'->>'body_type' = %s")
            params.append(body_type)
        conditions += f" AND ({' OR '.join(body_type_conditions)})"
    
    # 특성
    if selected_traits:
        for trait in selected_traits:
            conditions += """ AND EXISTS (
                SELECT 1
                FROM jsonb_array_elements_text(player_cards.full_data->'game_info'->'traits') AS trait
                WHERE trait = %s
            )"""
            params.append(trait)

    # 신규 특성 종류 무관 보유 여부
    if has_new_trait:
        conditions += """ AND EXISTS (
            SELECT 1
            FROM jsonb_array_elements_text(player_cards.full_data->'game_info'->'traits') AS card_trait
            WHERE card_trait IN (SELECT trait_name FROM player_traits WHERE trait_type = 'new')
        )"""
        
    # 특성 OR 조건: 신규끼리 OR, 일반끼리 OR, 두 그룹 사이는 AND
    for trait_list in (new_trait_list, normal_trait_list):
        if trait_list:
            conditions += """ AND EXISTS (
                SELECT 1
                FROM jsonb_array_elements_text(player_cards.full_data->'game_info'->'traits') AS card_trait
                WHERE card_trait = ANY(%s)
            )"""
            params.append(list(trait_list))    
    
    # 국가 팀컬러
    if nation_team_color:
        conditions += " AND player_cards.full_data->'basic_info'->>'nation' LIKE %s"
        params.append(f'%{nation_team_color}%')
    
    # 클럽 팀컬러 1
    if club_team_color_1:
        conditions += """ AND EXISTS (
           SELECT 1
            FROM jsonb_array_elements(player_cards.full_data->'basic_info'->'club_history') AS club_hist
            WHERE club_hist->>'club' = %s
        )"""
        params.append(club_team_color_1)
    
    # 클럽 팀컬러 2
    if club_team_color_2:
        conditions += """ AND EXISTS (
            SELECT 1
            FROM jsonb_array_elements(player_cards.full_data->'basic_info'->'club_history') AS club_hist
            WHERE club_hist->>'club' = %s
        )"""
        params.append(club_team_color_2)
    
    # 특성 팀컬러
    if trait_team_color:
        conditions += """ AND RIGHT(player_cards.spid::text, 6) IN (
            SELECT player_id
            FROM special_teamcolor_players
            WHERE teamcolor_id = (
                SELECT id FROM special_teamcolors WHERE name = %s
            )
        )"""
        params.append(trait_team_color)
    
    return conditions, params


@app.route('/')
def index():
    """메인 페이지 = 홈 화면"""
    return render_template('home.html')


_home_cache = {'data': None, 'time': None}


def format_post_time(dt):
    """커뮤니티 글 시간 표시
    - 1분 미만: 방금 / 1시간 미만: N분 전 / 24시간 미만: N시간 전
    - 24시간 이후: 월.일 (예: 10.13), 작년 이전 글은 연도 포함 (예: 25.12.30)
    """
    if not dt:
        return ''
    kst = pytz.timezone('Asia/Seoul')
    t = dt.replace(tzinfo=pytz.UTC) if dt.tzinfo is None else dt
    t = t.astimezone(kst)
    now = datetime.now(kst)
    sec = (now - t).total_seconds()
    if sec < 60:
        return '방금'
    if sec < 3600:
        return f'{int(sec // 60)}분 전'
    if sec < 24 * 3600:
        return f'{int(sec // 3600)}시간 전'
    if t.year == now.year:
        return t.strftime('%m.%d')
    return t.strftime('%y.%m.%d')


def _home_date(dt):
    """홈 표시용 날짜 (커뮤니티 목록과 같은 규칙)"""
    return format_post_time(dt)


@app.route('/api/home_summary')
def home_summary():
    """홈 화면 요약 (5분간 재사용)"""
    now = datetime.now()
    if _home_cache['data'] and (now - _home_cache['time']).total_seconds() < 300:
        return jsonify(_home_cache['data'])

    conn = get_db_connection()
    cur = conn.cursor()

    # 인기 팀컬러 TOP 20
    cur.execute("""
        SELECT crawl_date, x->'_order' AS tc_order, x->'_usage' AS tc_usage, x->'_logos' AS tc_logos
        FROM (
            -- full_data(약 1MB)를 한 번만 풀어서 필요한 키만 꺼냄 (-> 를 여러 번 쓰면 매번 다시 풀어서 느림)
            SELECT crawl_date,
                   (SELECT jsonb_object_agg(key, value) FROM jsonb_each(full_data)
                    WHERE key IN ('_order', '_usage', '_logos')) AS x
            FROM card_tierlist_rankings
            ORDER BY crawl_date DESC, id DESC
            LIMIT 1
        ) t
    """)
    row = cur.fetchone()
    teamcolors, tc_date, tc_prev_date = [], '', ''
    if row:
        usage = row['tc_usage'] or {}
        logos = row['tc_logos'] or {}
                # 7일 전 순위 (그날 데이터가 없으면 그 이전 중 가장 가까운 날)
        cur.execute("""
            SELECT crawl_date,
                   (SELECT value FROM jsonb_each(full_data) WHERE key = '_order') AS tc_order
            FROM card_tierlist_rankings
            WHERE crawl_date <= %s
            ORDER BY crawl_date DESC, id DESC
            LIMIT 1
        """, (row['crawl_date'] - timedelta(days=7),))
        prev = cur.fetchone()
        if prev:
            tc_prev_date = f"{prev['crawl_date'].month}월 {prev['crawl_date'].day}일"
        # 티어리스트와 같은 기준: '단일 팀'(팀컬러 없는 자유 조합) 등은 순위에서 빼고 매김 (지난주 순위도 똑같이)
        prev_order = [n for n in ((prev['tc_order'] or []) if prev else []) if n not in TIERLIST_EXCLUDE_TEAMCOLORS]
        prev_rank = {n: i for i, n in enumerate(prev_order, 1)}
        cur_order = [n for n in (row['tc_order'] or []) if n not in TIERLIST_EXCLUDE_TEAMCOLORS]

        for i, name in enumerate(cur_order[:20], 1):   # 홈은 10개씩 두 쪽(1~10 / 11~20)으로 보여줌
            cnt = usage.get(name, 0)
            if not prev_rank:
                change = None              # 비교할 과거 데이터 없음
            elif name in prev_rank:
                change = prev_rank[name] - i   # +면 상승, -면 하락, 0이면 유지
            else:
                change = 'new'
            teamcolors.append({'rank': i, 'name': name, 'count': cnt,
                               'ratio': round(cnt / 10000, 4), 'logo': logos.get(name, ''),
                               'change': change})
        tc_date = f"{row['crawl_date'].month}월 {row['crawl_date'].day}일"

    # 포지션별 신규 특성 1위
    cur.execute("SELECT source, position, trait_name, ratio, data_date FROM new_trait_stats WHERE rank = 1")
    traits = {'ranker': {}, 'nexon': {}}
    trait_dates = {}
    for r in cur.fetchall():
        traits.setdefault(r['source'], {})[r['position']] = {'name': r['trait_name'], 'ratio': r['ratio']}
        if r['data_date'] and r['source'] not in trait_dates:
            _, m, d = r['data_date'][:10].split('-')
            trait_dates[r['source']] = f"{int(m)}월 {int(d)}일"

    # 커뮤니티 최신글 (공지·업데이트 제외)
    cur.execute("""
        SELECT p.id, p.category, p.title, p.created_at,
               (SELECT COUNT(*) FROM community.comments c
                WHERE c.post_id = p.id AND c.is_deleted = false) AS comment_count
        FROM community.posts p
        WHERE p.is_deleted = false AND p.is_notice = false AND p.category <> '업데이트'
        ORDER BY p.created_at DESC
        LIMIT 9
    """)
    community = [{'id': r['id'], 'category': r['category'], 'title': r['title'],
                  'comment_count': r['comment_count'], 'date': _home_date(r['created_at'])}
                 for r in cur.fetchall()]

    # 스쿼드 글 평가 수 (커뮤니티 목록과 같은 기준) → 홈에서 체크 아이콘 + 숫자로 표시
    squad_ids = [p['id'] for p in community if p['category'] == '스쿼드']
    if squad_ids:
        try:
            cur.execute("""
                SELECT post_id, COUNT(*) AS n FROM community.squad_ratings
                WHERE post_id = ANY(%s::int[]) GROUP BY post_id
            """, (squad_ids,))
            rate_counts = {r['post_id']: r['n'] for r in cur.fetchall()}
            for p in community:
                p['rating_count'] = rate_counts.get(p['id'], 0)
        except Exception as e:
            cur.connection.rollback()
            print(f"홈 스쿼드 평가 수 불러오기 실패: {e}")

    # 최근 선수 후기 (답글 제외)
    cur.execute("""
        SELECT r.id, r.spid, r.rating, r.content, r.created_at, pc.player_name, s.season_img_url
        FROM player_reviews r
        LEFT JOIN player_cards pc ON pc.spid = r.spid
        LEFT JOIN seasons s ON s.season_id = CAST(LEFT(r.spid::text, 3) AS INTEGER)
        WHERE r.is_deleted = false AND r.parent_comment_id IS NULL
        ORDER BY r.created_at DESC
        LIMIT 6
    """)
    reviews = [{'id': r['id'], 'spid': r['spid'], 'rating': r['rating'], 'player_name': r['player_name'] or '',
                # 점수만 남긴 후기 → 홈에서 게이지/문구 번갈아 표시
                'quick': not (r['content'] or '').strip() and bool(r['rating']),
                'season_img': r['season_img_url'] or '',
                # 점수만 남긴 빠른 평가는 내용 대신 '10점 만점에 N점'
                'content': ((r['content'] or '').strip() or (f"10점 만점에 {r['rating']}점" if r['rating'] else ''))[:80],
                'date': _home_date(r['created_at'])}
               for r in cur.fetchall()]

    # 업데이트
    cur.execute("""
        SELECT id, title, created_at, COALESCE(is_notice, false) AS pinned FROM community.posts
        WHERE is_deleted = false AND category = '업데이트'
        ORDER BY COALESCE(is_notice, false) DESC, created_at DESC
        LIMIT 9
    """)
    # 공지로 지정한 업데이트 글은 맨 위 고정 (커뮤니티 공지 버튼으로 켜고 끔)
    updates = [{'id': r['id'], 'title': r['title'], 'date': _home_date(r['created_at']),
                'pinned': r['pinned']}
               for r in cur.fetchall()]

    cur.close()
    conn.close()

    data = {'success': True, 'teamcolor_date': tc_date, 'teamcolor_prev_date': tc_prev_date,
            'teamcolors': teamcolors, 'traits': traits, 'trait_dates': trait_dates,
            'community': community, 'reviews': reviews, 'updates': updates}
    _home_cache['data'], _home_cache['time'] = data, now
    return jsonify(data)


# 홈: 구단가치별 랭커 스쿼드 구간 (단위: BP / 1억 = 1e8, 1조 = 1e12)
#   2026-11 재구성: gd_stats.py 의 BUCKETS 와 같은 경계
HOME_SQUAD_BUCKETS = [
    (1e8, 20e8, '1~20억'),      # 이름은 티어리스트·스메 미니티와 같은 형식
    (20e8, 50e8, '20~50억'),
    (50e8, 100e8, '50~100억'),
    (100e8, 150e8, '100~150억'),
    (150e8, 300e8, '150~300억'),
    (300e8, 500e8, '300~500억'),
    (500e8, None, '500억+'),
]
HOME_SQUAD_MIN_BUILDUP = 8   # 이 강화 단계 미만 카드가 하나라도 있으면 홈에 표시하지 않음
_home_squad_cache = {'data': None, 'time': None}

def is_complete_squad(r):
    """완성된 스쿼드인지 (선수 11명 이상 + 모든 카드가 기준 강화 단계 이상)"""
    squad = r.get('squad') or []
    return len(squad) >= 11 and all((s.get('buildup') or 0) >= HOME_SQUAD_MIN_BUILDUP for s in squad)


@app.route('/api/home_squads')
def home_squads():
    """홈 화면: 구단가치 구간별 상위 랭커 스쿼드 10개 (10분간 재사용)"""
    now = datetime.now()
    if _home_squad_cache['data'] and (now - _home_squad_cache['time']).total_seconds() < 600:
        return jsonify(_home_squad_cache['data'])

    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("""
        SELECT crawl_date, squad_full_data,
               (SELECT value FROM jsonb_each(full_data) WHERE key = '_logos') AS logos
        FROM card_tierlist_rankings
        ORDER BY crawl_date DESC, id DESC
        LIMIT 1
    """)
    row = cur.fetchone()
    if not row:
        cur.close()
        conn.close()
        return jsonify({'success': False, 'message': '데이터가 없습니다'}), 404

    squad_data = row['squad_full_data'] or {}
    if isinstance(squad_data, str):
        squad_data = json.loads(squad_data)
    logos = row['logos'] or {}
    # PS 작업: 같은 날짜의 위치 보정 결과 (없으면 A1 배치 그대로)
    pos_all = {}
    try:
        cur.execute("SELECT data FROM ranker_positions WHERE crawl_date = %s", (row['crawl_date'],))
        pr = cur.fetchone()
        pos_all = (pr['data'] if pr else None) or {}
    except Exception:
        conn.rollback()

    # 팀컬러 구분 없이 전체 랭커를 순위순으로
    rankers = []
    for tc, lst in squad_data.items():
        for r in lst or []:
            rankers.append((r.get('rank') or 999999, tc, r))
    rankers.sort(key=lambda x: x[0])

    buckets = []
    for lo, hi, label in HOME_SQUAD_BUCKETS:
        picked = []
        for rank, tc, r in rankers:
            v = r.get('squad_value') or 0
            if v >= lo and (hi is None or v < hi):
                squad = r.get('squad', [])
                # 미완성 스쿼드 제외: 선수가 11명 미만이거나, 강화 단계가 기준 미만인 카드가 있으면 건너뜀
                if len(squad) < 11 or any((s.get('buildup') or 0) < HOME_SQUAD_MIN_BUILDUP for s in squad):
                    continue
                pos_map = pos_all.get(r.get('nickname', '')) or {}
                picked.append({
                    'rank': rank, 'nickname': r.get('nickname', ''),
                    'teamcolor': tc, 'logo': logos.get(tc, ''), 'value': v,
                    'squad': [{'p': pos_map.get(str(s.get('spid')), s.get('position')),
                               'spid': s.get('spid'), 'b': s.get('buildup') or 0}
                              for s in r.get('squad', [])]
                })
                if len(picked) >= 20:
                    break
        buckets.append({'label': label, 'min': lo, 'max': hi, 'squads': picked})

    # 화면에 나오는 카드들의 시즌 이미지와 신규 특성
    spids = list({int(p['spid']) for b in buckets for s in b['squads'] for p in s['squad'] if p.get('spid')})
    season_imgs, card_traits, card_names = {}, {}, {}
    if spids:
        cur.execute("SELECT season_id, season_img_url FROM seasons")
        season_imgs = {str(r['season_id']): r['season_img_url'] for r in cur.fetchall()}

        cur.execute("SELECT trait_name FROM player_traits WHERE trait_type = 'new'")
        new_trait_names = set(r['trait_name'] for r in cur.fetchall())

        cur.execute(
            "SELECT spid, player_name, full_data->'game_info'->'traits' AS traits FROM player_cards WHERE spid = ANY(%s)",
            (spids,)
        )
        for r in cur.fetchall():
            card_names[str(r['spid'])] = (r['player_name'] or '').strip().split(' ')[-1]
            traits = r['traits'] or []
            found = next((t for t in traits if t in new_trait_names), None)
            if found:
                card_traits[str(r['spid'])] = found
    cur.close()
    conn.close()

    for b in buckets:
        for s in b['squads']:
            for p in s['squad']:
                sp = str(p.get('spid') or '')
                p['season'] = season_imgs.get(sp[:3], '')
                p['trait'] = card_traits.get(sp)
                p['name'] = card_names.get(sp, '')

    data = {'success': True,
            'date': f"{row['crawl_date'].month}월 {row['crawl_date'].day}일",
            'buckets': buckets}
    _home_squad_cache['data'], _home_squad_cache['time'] = data, now
    return jsonify(data)


# ── 커뮤니티 글 HTML 정화 ─────────────────────────────────────
# 에디터(Quill)가 만드는 태그만 허용하고, 스크립트·이벤트 속성·외부 iframe 등은 제거
ANON_NAME = '큐붕이'  # 비로그인 사용자 기본 이름
_ANON_ALIASES = {'', '익명', ANON_NAME}  # 예전 기본 이름 '익명'도 큐붕이로 취급


def is_anon_name(name):
    return (name or '').strip() in _ANON_ALIASES


@app.template_filter('display_author')
def display_author(name):
    """화면 표시용 이름: 예전 '익명'은 큐붕이로 보여줌 (DB는 그대로)"""
    return ANON_NAME if is_anon_name(name) else name


def _ip_prefix(ip):
    """IP 앞 두 자리 (예: 118.235.x.x -> 118.235). IPv6는 앞 두 블록"""
    if not ip:
        return None
    sep = ':' if ':' in ip else '.'
    parts = ip.split(sep)
    return sep.join(parts[:2]) if len(parts) >= 2 else ip


def _anon_op_match(post_ip, post_pw_hash, c_ip, c_pw_hash):
    """비회원 글쓴이 판단 (IP·비밀번호 기준)
    - 같은 IP이거나
    - 비밀번호가 같고 IP 앞 두 자리도 같음 (휴대폰 데이터처럼 IP 뒷자리만 바뀐 경우)
    ※ 비밀번호만 같은 경우는 인정하지 않음 (1234 같은 흔한 비밀번호가 겹쳐 남이 글쓴이로 표시되는 문제)
    """
    if c_ip and post_ip and c_ip == post_ip:
        return True
    same_pw = bool(c_pw_hash) and c_pw_hash == post_pw_hash
    return same_pw and _ip_prefix(c_ip) is not None and _ip_prefix(c_ip) == _ip_prefix(post_ip)


def _is_anon_op(post, c):
    """비회원 글의 글쓴이 댓글인지
    1) 댓글 작성 시 같은 브라우저로 확인해서 저장한 값 (comments.is_op)
    2) 같은 IP, 또는 같은 비밀번호 + IP 앞 두 자리
    """
    if c.get('user_id'):
        return False
    if c.get('is_op'):
        return True
    return _anon_op_match(post.get('author_ip'), post.get('password_hash'),
                          c.get('author_ip'), c.get('password_hash'))


# ===== 대댓글(펨코식): 누구에게 단 답글인지 reply_to_id 로 저장 =====
# parent_comment_id 는 지금처럼 '맨 위 원댓글' 묶음용, reply_to_id 는 '바로 위 대상 댓글'
_reply_col_ready = False
REPLY_MAX_DEPTH = 3   # 들여쓰기 최대 단계 (그보다 깊으면 같은 단계에 붙음)


def ensure_reply_to_column(cur):
    """comments 테이블에 reply_to_id 칸이 없으면 추가 (서버 켜진 뒤 한 번만)"""
    global _reply_col_ready
    if _reply_col_ready:
        return
    cur.execute("ALTER TABLE community.comments ADD COLUMN IF NOT EXISTS reply_to_id INTEGER")
    _reply_col_ready = True


def build_comment_rows(comments):
    """댓글을 화면 순서대로 펼침: 원댓글 → 그 아래 답글들(대상 댓글 바로 아래, 시간순)
    각 줄에 depth(0=원댓글, 1~3=답글 단계)와 reply_to_name(누구에게 단 답글인지) 표시"""
    by_id = {c['id']: c for c in comments}
    children = {}
    roots = []
    for c in comments:
        root_id = c.get('parent_comment_id')
        if not root_id:
            roots.append(c)
            continue
        if root_id not in by_id:
            continue   # 원댓글이 안 보이면(삭제) 답글도 숨김 (기존과 같음)
        target = c.get('reply_to_id')
        if not target or target not in by_id:
            target = root_id   # 예전 답글이거나 대상이 삭제됐으면 원댓글에 단 답글로
        children.setdefault(target, []).append(c)

    def sort_key(x):
        return (x.get('created_at') is None, x.get('created_at'), x.get('id'))

    rows = []

    def walk(node, depth):
        for child in sorted(children.get(node['id'], []), key=sort_key):
            child['depth'] = min(depth, REPLY_MAX_DEPTH)
            child['reply_to_name'] = node.get('display_name')
            rows.append(child)
            walk(child, depth + 1)

    for r in sorted(roots, key=sort_key):
        r['depth'] = 0
        r['reply_to_name'] = None
        rows.append(r)
        walk(r, 1)
    return rows


def label_comment_authors(post, comments):
    """댓글 작성자 표시 정리
    - 글쓴이 본인 댓글: is_op=True (회원 글은 회원 ID, 비회원 글은 같은 브라우저/같은 IP/같은 비밀번호+IP 앞 두 자리)
    - 기본 이름(큐붕이/익명) 비회원: 글 안에서 처음 댓글 단 순서대로 큐붕이1, 큐붕이2 ... (같은 IP는 같은 번호)
    - 번호는 삭제된 댓글까지 포함해 매겨서, 삭제돼도 다른 사람 번호가 바뀌지 않음
    """
    numbers = {}
    for c in sorted(comments, key=lambda x: (x.get('created_at') is None, x.get('created_at'), x.get('id'))):
        if post.get('user_id'):
            c['is_op'] = bool(c.get('user_id')) and c.get('user_id') == post.get('user_id')
        else:
            c['is_op'] = _is_anon_op(post, c)

        if not c.get('user_id') and is_anon_name(c.get('author')) and not c['is_op']:
            key = c.get('author_ip') or c.get('ip_hash') or f"c{c.get('id')}"
            if key not in numbers:
                numbers[key] = len(numbers) + 1
            c['display_name'] = f'{ANON_NAME}{numbers[key]}'
        else:
            c['display_name'] = display_author(c.get('author'))
COMMUNITY_CATEGORIES = ['잡담', '꿀팁', '스쿼드', '선수 후기', '전술', '강화/득템', '감독모드', '미니 페이스온', '명장면']
_POST_ALLOWED_TAGS = {'p', 'br', 'span', 'strong', 'b', 'em', 'i', 'u', 's', 'strike', 'del',
                      'h1', 'h2', 'h3', 'blockquote', 'pre', 'code', 'ol', 'ul', 'li',
                      'a', 'img', 'iframe'}
_POST_ALLOWED_ATTRS = {
    '*': {'class', 'style'},
    'a': {'href', 'target'},
    'img': {'src', 'alt', 'width', 'height'},
    'iframe': {'src', 'frameborder', 'allowfullscreen', 'width', 'height'},
    'li': {'data-list'},
    'pre': {'spellcheck'},
}
_POST_DATA_IMG = re.compile(r'^data:image/(png|jpe?g|gif|webp);base64,', re.I)
_POST_VIDEO_SRC = re.compile(r'^https://(www\.)?(youtube\.com|youtube-nocookie\.com)/embed/[\w\-]+')


def _post_attr_filter(tag, attr, value):
    if tag == 'iframe' and attr == 'src':
        return value if _POST_VIDEO_SRC.match(value) else None  # 유튜브 영상만 허용
    if tag == 'img' and attr == 'src':
        # data: 이미지는 일반 사진 형식만 (SVG는 코드 실행 가능해서 제외)
        return value if value.startswith(('https://', 'http://')) or _POST_DATA_IMG.match(value) else None
    if tag == 'a' and attr == 'href':
        return value if value.startswith(('https://', 'http://', '/')) else None
    if attr == 'class':
        kept = [c for c in value.split() if c.startswith('ql-')]  # 에디터 정렬/들여쓰기 클래스만
        return ' '.join(kept) or None
    return value


def clean_post_html(html):
    """커뮤니티 글 본문에서 허용된 HTML만 남김 (저장 시 + 표시 시 모두 사용)"""
    if not html:
        return ''
    return nh3.clean(html, tags=_POST_ALLOWED_TAGS, attributes=_POST_ALLOWED_ATTRS,
                     attribute_filter=_post_attr_filter,
                     url_schemes={'http', 'https', 'data'},
                     filter_style_properties={'color', 'background-color'})


@app.route('/community')
def community_list():
    """커뮤니티 메인 - 게시글 목록"""
    conn = get_db_connection()
    try:
        cur = conn.cursor()
        return _community_list(cur)
    finally:
        conn.close()


COMMUNITY_PER_PAGE = 20


def _board_params(args):
    """목록 상태(카테고리/인기글/검색/페이지)를 URL 파라미터에서 읽기"""
    return {
        'category': args.get('category', ''),
        'page': max(args.get('page', 1, type=int) or 1, 1),
        'search_type': args.get('search_type', ''),
        'keyword': args.get('keyword', ''),
        'show_popular': args.get('popular', '') == 'true',
    }


def _board_conditions(bp, is_admin):
    """목록 조건(WHERE)과 파라미터 생성"""
    params = []
    conditions = []

    # 카테고리 필터
    if bp['category']:
        conditions.append("category = %s")
        params.append(bp['category'])
    else:
        # 전체글·인기글·전체 검색에서는 관리자 업데이트 글 제외 (업데이트 탭에서만 보이게)
        conditions.append("COALESCE(category, '') <> '업데이트'")

    # 인기글 필터
    if bp['show_popular']:
        conditions.append("is_popular = true")

    # 검색 조건 (띄어쓰기 무시, 여러 단어는 모두 포함)
    keyword, search_type = bp['keyword'], bp['search_type']
    if keyword and search_type:
        columns = {
            'title': ["REPLACE(title, ' ', '')"],
            'content': ["REPLACE(content, ' ', '')"],
            'title_content': ["REPLACE(title, ' ', '')", "REPLACE(content, ' ', '')"],
            'author': ["REPLACE(author, ' ', '')"],
        }
        search_conditions = []
        for kw in keyword.split():
            like = f'%{kw}%'
            if search_type == 'comment':
                search_conditions.append("""id IN (SELECT post_id FROM community.comments
                                               WHERE REPLACE(content, ' ', '') ILIKE %s)""")
                params.append(like)
            elif search_type == 'author' and is_anon_name(kw):
                search_conditions.append("REPLACE(author, ' ', '') IN ('익명', %s)")
                params.append(ANON_NAME)
            elif search_type in columns:
                cols = columns[search_type]
                search_conditions.append('(' + ' OR '.join(f'{c} ILIKE %s' for c in cols) + ')')
                params.extend([like] * len(cols))
        if search_conditions:
            conditions.append(f"({' AND '.join(search_conditions)})")

    # 일반 사용자는 삭제되지 않은 글만 보기
    if not is_admin:
        conditions.append("is_deleted = false")

    # 공지: 전체글·인기글에서는 목록 위 '접는 공지 띠'로만 보여주고 목록에서는 제외
    #       카테고리 탭(업데이트 등)에서는 원래 카테고리 목록에도 그대로 표시 (공지 띠에도 함께 노출)
    if not bp['category']:
        conditions.append("COALESCE(is_notice, false) = false")

    return conditions, params


def _board_qs(bp, page=None):
    """글 링크/페이지 링크에 붙일 목록 상태 쿼리스트링"""
    q = {}
    if bp['show_popular']:
        q['popular'] = 'true'
    if bp['category']:
        q['category'] = bp['category']
    if bp['keyword'] and bp['search_type']:
        q['search_type'] = bp['search_type']
        q['keyword'] = bp['keyword']
    page = page if page is not None else bp['page']
    if page and page > 1:
        q['page'] = page
    return urllib.parse.urlencode(q)


_tc_logo_cache = {'map': None, 'time': 0}   # {팀컬러 이름: 로고 주소} 1시간 캐시
_SQUAD_TITLE_TC = re.compile(r'^\s*\[([^\]·]+?)\s*·')   # "[독일 · 8871만 · 4-2-4] ..." → 독일


def teamcolor_logo_map(cur):
    """팀컬러 이름 → 로고 주소 (커뮤니티 스쿼드 글 제목 앞 로고용)"""
    if _tc_logo_cache['map'] is not None and time.time() - _tc_logo_cache['time'] < 3600:
        return _tc_logo_cache['map']
    try:
        cur.execute("SELECT name, image_url FROM teamcolor_effects WHERE image_url IS NOT NULL AND image_url <> ''")
        _tc_logo_cache['map'] = {r['name']: r['image_url'] for r in cur.fetchall()}
        _tc_logo_cache['time'] = time.time()
    except Exception as e:
        cur.connection.rollback()
        print(f"팀컬러 로고 불러오기 실패: {e}")
        return _tc_logo_cache['map'] or {}
    return _tc_logo_cache['map']


def build_board(cur, args, anchor_post=None, with_notices=True):
    """커뮤니티 목록 데이터 (목록 화면 + 글 아래 목록 공용)
    anchor_post: 글 상세에서 page 파라미터가 없으면 그 글이 들어 있는 페이지를 찾아서 보여줌
    """
    bp = _board_params(args)
    is_admin = session.get('user_role') == 'admin'
    conditions, params = _board_conditions(bp, is_admin)
    where = " WHERE " + " AND ".join(conditions)

    # 전체 글 수
    cur.execute("SELECT COUNT(*) FROM community.posts" + where, params)
    total_count = cur.fetchone()['count']
    total_pages = max((total_count + COMMUNITY_PER_PAGE - 1) // COMMUNITY_PER_PAGE, 1)

    # 글 상세에서 page가 따로 없으면: 현재 글보다 최신 글 수로 페이지 계산
    if anchor_post is not None and 'page' not in args and anchor_post.get('created_at'):
        cur.execute("SELECT COUNT(*) FROM community.posts" + where + " AND created_at > %s",
                    params + [anchor_post['created_at']])
        newer = cur.fetchone()['count']
        bp['page'] = newer // COMMUNITY_PER_PAGE + 1

    bp['page'] = min(bp['page'], total_pages)

    # 목록 (본문 전체는 가져오지 않음: 사진이 본문에 들어 있어 글당 수백 KB)
    cur.execute("""
        SELECT id, category, title, preview, author, author_ip, created_at, views, likes, dislikes,
               is_notice, is_deleted,
               (POSITION('<img' IN content) > 0) AS has_image,
               (POSITION('<iframe' IN content) > 0
                OR POSITION('youtube.com' IN content) > 0
                OR POSITION('youtu.be' IN content) > 0) AS has_video,
               (SELECT COUNT(*) FROM community.comments c
                WHERE c.post_id = community.posts.id AND c.is_deleted = false) AS comment_count
        FROM community.posts""" + where + """
        ORDER BY created_at DESC
        LIMIT %s OFFSET %s
    """, params + [COMMUNITY_PER_PAGE, (bp['page'] - 1) * COMMUNITY_PER_PAGE])
    posts = cur.fetchall()

    # 스쿼드 글 평가 수 (한 번에 모아서)
    squad_ids = [p['id'] for p in posts if p.get('category') == '스쿼드' and p.get('has_image')]
    rate_counts = {}
    if squad_ids:
        try:
            ensure_squad_rate_table(cur)
            cur.execute("""
                SELECT post_id, COUNT(*) AS n FROM community.squad_ratings
                WHERE post_id = ANY(%s::int[]) GROUP BY post_id
            """, (squad_ids,))
            rate_counts = {r['post_id']: r['n'] for r in cur.fetchall()}
        except Exception as e:
            cur.connection.rollback()
            print(f"스쿼드 평가 수 불러오기 실패: {e}")

    # 스쿼드 메이커에서 쓴 글 제목 "[팀컬러 · 구단가치 · 포메이션]" → 제목 앞 팀컬러 로고
    logo_map = teamcolor_logo_map(cur) if any(p.get('category') == '스쿼드' for p in posts) else {}

    for p in posts:
        p['rating_count'] = rate_counts.get(p['id'], 0)
        p['display_date'] = format_post_time(p['created_at'])
        p['ip_display'] = format_ip_display(p.get('author_ip'))
        m = _SQUAD_TITLE_TC.match(p.get('title') or '') if p.get('category') == '스쿼드' else None
        p['tc_logo'] = logo_map.get(m.group(1).strip()) if m else None

    # 공지 목록 (검색 중이 아닐 때만, 최신순, 가벼운 컬럼만)
    notices = []
    if with_notices and not bp['keyword']:
        cur.execute("""
            SELECT id, title, created_at FROM community.posts
            WHERE is_notice = true AND is_deleted = false
            ORDER BY created_at DESC
            LIMIT 10
        """)
        notices = cur.fetchall()

    return {
        'posts': posts,
        'notices': notices,
        'current_page': bp['page'],
        'total_pages': total_pages,
        'category': bp['category'],
        'search_type': bp['search_type'],
        'keyword': bp['keyword'],
        'show_popular': bp['show_popular'],
        'board_qs': _board_qs(bp),
        'page_qs': _board_qs(bp, page=0),   # 페이지 번호 링크용 (page 제외)
    }


def _community_list(cur):
    board = build_board(cur, request.args)
    return render_template('community.html', current_post_id=None, **board)


@app.route('/community/write', methods=['GET', 'POST'])
def community_write():
    """글쓰기"""
    if request.method == 'POST':
        blocked = anon_write_block('post')
        if blocked:
            return blocked
        category = request.form.get('category')
        is_admin = session.get('user_role') == 'admin'
        if category not in COMMUNITY_CATEGORIES and not (category == '업데이트' and is_admin):
            return redirect('/community')
        title = (request.form.get('title') or '').strip()[:200]
        content = clean_post_html(request.form.get('content') or '')  # 허용된 HTML만 저장
        if not title or not content.strip():
            return redirect('/community/write')

        # 로그인 여부 확인
        if 'user_id' in session:
            # 로그인 상태: 세션 정보 사용
            author = session.get('user_name', '익명')
            author_ip = None  # 로그인 유저는 IP 저장 안 함
            password_hash = None  # 로그인 유저는 비밀번호 불필요
            user_id = session.get('user_id')  # 작성자 ID 저장
        else:
            # 비로그인 상태: 폼 데이터 사용
            author = (request.form.get('author') or '').strip()[:100] or ANON_NAME
            password = request.form.get('password', '')
            author_ip = get_client_ip()
            password_hash = hash_password(password) if password else None
            user_id = None
        
        conn = get_db_connection()
        try:
            cur = conn.cursor()
            cur.execute("""
                INSERT INTO community.posts (category, title, content, preview, author, author_ip, password_hash, user_id, created_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING id
            """, (category, title, content, make_post_preview(content), author, author_ip, password_hash, user_id, datetime.now(pytz.UTC)))
            new_id = cur.fetchone()['id']
            conn.commit()

            # 비회원: 이 브라우저에 '내가 쓴 글' 기록 (댓글 달 때 글쓴이 표시용, 최근 50개)
            if not user_id:
                my_posts = [pid for pid in session.get('my_posts', []) if pid != new_id]
                session['my_posts'] = (my_posts + [new_id])[-50:]
                session.permanent = True
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

        return redirect('/community')
    
    return render_template('community_write.html')


def _should_count_view(post_id):
    """최근 본 글 목록(세션)에 없거나 6시간이 지났으면 True"""
    now = int(datetime.now(pytz.UTC).timestamp())
    viewed = session.get('viewed_posts', {})
    key = str(post_id)
    if now - viewed.get(key, 0) < 6 * 3600:
        return False
    viewed[key] = now
    # 쿠키 용량 보호: 최근 30개만 유지
    if len(viewed) > 30:
        viewed = dict(sorted(viewed.items(), key=lambda x: x[1])[-30:])
    session['viewed_posts'] = viewed
    return True


@app.route('/community/post/<int:post_id>')
def community_post(post_id):
    """게시글 상세보기"""
    conn = get_db_connection()
    try:
        cur = conn.cursor()
        return _community_post(conn, cur, post_id)
    finally:
        conn.close()
        
def make_post_preview(content, length=150):
    """목록용 미리보기: 태그·사진 빼고 본문 앞부분만"""
    import html as html_lib
    text = re.sub(r'<(style|script)[^>]*>.*?</\1>', ' ', content or '', flags=re.I | re.S)
    text = re.sub(r'<[^>]+>', ' ', text)
    text = re.sub(r'\s+', ' ', html_lib.unescape(text)).strip()
    return text[:length]        
        
def first_post_image(content):
    """본문에서 첫 번째 사진 주소 찾기"""
    m = re.search(r'<img[^>]+src=["\']([^"\']+)["\']', content or '')
    return m.group(1) if m else None


@app.route('/community/post/<int:post_id>/image')
def community_post_image(post_id):
    """본문 첫 사진을 이미지 파일로 내보내기 (카톡 미리보기용)"""
    conn = get_db_connection()
    try:
        cur = conn.cursor()
        cur.execute("SELECT content FROM community.posts WHERE id = %s AND is_deleted = false", (post_id,))
        row = cur.fetchone()
        cur.close()
    finally:
        conn.close()
    src = first_post_image(row['content']) if row else None
    if src and src.startswith(('http://', 'https://')):
        # 외부 주소는 넥슨 이미지 서버(https)만 넘겨줌 — 다른 사이트로 보내는 통로(피싱 악용) 방지
        host = (urllib.parse.urlparse(src).hostname or '').lower()
        if src.startswith('https://') and (host == 'nexoncdn.co.kr' or host.endswith('.nexoncdn.co.kr')):
            return redirect(src)
        abort(404)
    if not src or not src.startswith('data:image/'):
        abort(404)
    header, _, data = src.partition(',')
    mime = header[5:].split(';')[0].lower()
    if mime not in ('image/png', 'image/jpeg', 'image/jpg', 'image/gif', 'image/webp'):
        abort(404)   # SVG 등은 내보내지 않음 (fconq.com 주소에서 코드 실행 방지)
    try:
        img = base64.b64decode(data)
    except Exception:
        abort(404)
    resp = Response(img, mimetype=mime)
    resp.headers['Cache-Control'] = 'public, max-age=86400'
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    return resp        


def _community_post(conn, cur, post_id):
    # 조회수 증가 (같은 브라우저는 6시간에 한 번만 집계)
    if _should_count_view(post_id):
        cur.execute("UPDATE community.posts SET views = views + 1 WHERE id = %s", (post_id,))
        conn.commit()
    
    # 게시글 조회
    cur.execute("SELECT * FROM community.posts WHERE id = %s", (post_id,))
    post = cur.fetchone()

    if not post:
        cur.close()
        conn.close()
        return "게시글을 찾을 수 없습니다", 404

    # 삭제된 게시글 접근 제한 (관리자는 제외)
    if post.get('is_deleted') and session.get('user_role') != 'admin':
        cur.close()
        conn.close()
        return "삭제된 게시글입니다", 403
    
    # 메인 게시글 IP 표시 추가
    post['ip_display'] = format_ip_display(post.get('author_ip'))
    # 글 작성 시간 UTC → KST (표시용). created_at 원본은 아래 목록 페이지 계산에 쓰여서 그대로 둠
    post['created_kst'] = (post['created_at'].replace(tzinfo=pytz.UTC).astimezone(pytz.timezone('Asia/Seoul'))
                           if post['created_at'] else None)
    
    
    # 관리자 여부 확인
    is_admin = session.get('user_role') == 'admin'

    # 댓글 조회 (일반 사용자는 삭제되지 않은 댓글만)
    try:
        ensure_reply_to_column(cur)
        conn.commit()
    except Exception as e:
        conn.rollback()
        print(f"reply_to_id 칸 확인 실패: {e}")
    if is_admin:
        cur.execute("""
            SELECT * FROM community.comments 
            WHERE post_id = %s 
            ORDER BY parent_comment_id NULLS FIRST, created_at ASC
        """, (post_id,))
    else:
        cur.execute("""
            SELECT * FROM community.comments 
            WHERE post_id = %s AND is_deleted = false
            ORDER BY parent_comment_id NULLS FIRST, created_at ASC
        """, (post_id,))    
    comments = cur.fetchall()
    # 댓글 시간 UTC → KST 변환
    kst = pytz.timezone('Asia/Seoul')
    for comment in comments:
        if comment['created_at']:
            utc_time = comment['created_at'].replace(tzinfo=pytz.UTC)
            comment['created_at'] = utc_time.astimezone(kst)    
    
    for comment in comments:
        comment['ip_display'] = format_ip_display(comment.get('author_ip'))

    # 큐붕이 번호 / 글쓴이 표시
    label_comment_authors(post, comments)
    # 대댓글 순서·단계 정리 (펨코식)
    comment_rows = build_comment_rows(comments)
    
    # 본문 정화 (예전 글 포함, 허용된 HTML만 출력)
    post['content'] = clean_post_html(post.get('content'))

    # 검색엔진/공유 미리보기용 요약 (태그 제거한 본문 앞부분)
    plain = re.sub(r'<[^>]+>', ' ', post['content'])
    plain = re.sub(r'\s+', ' ', plain).strip()
    post['summary'] = (plain[:120] + '…') if len(plain) > 120 else (plain or post['title'])
    
    
    # 카톡 미리보기 이미지: 본문 첫 사진 (없으면 템플릿에서 fconq_og.png)
    first_img = first_post_image(post['content'])
    if first_img and first_img.startswith('data:image/'):
        post['og_image'] = url_for('community_post_image', post_id=post['id'], _external=True)
    else:
        post['og_image'] = first_img

    # 스쿼드 한 번 탭 평가 (스쿼드 + 이미지 글만)
    squad_rating = None
    if squad_rate_eligible(post):
        try:
            ensure_squad_rate_table(cur)
            squad_rating = squad_rate_summary(cur, post['id'], squad_rate_voter_key())
        except Exception as e:
            conn.rollback()
            print(f"스쿼드 평가 불러오기 실패: {e}")

    # 수정/삭제 버튼 노출: 관리자, 비로그인 글(비밀번호로 확인), 로그인 글은 작성자 본인만
    post['can_manage'] = (is_admin or not post.get('user_id')
                          or session.get('user_id') == post.get('user_id'))

    # 글 아래 목록 (보던 목록 그대로, 현재 글이 들어 있는 페이지)
    board = build_board(cur, request.args, anchor_post=post, with_notices=False)

    return render_template('community_post.html',
                         post=post,
                         comments=comments,
                         comment_rows=comment_rows,
                         squad_rating=squad_rating,
                         current_post_id=post['id'],
                         **board)


@app.route('/community/comment/<int:post_id>', methods=['POST'])
def add_comment(post_id):
    """댓글 추가 (로그인/비로그인 모두 가능)"""
    blocked = anon_write_block('comment')
    if blocked:
        return blocked
    conn = get_db_connection()
    cur = conn.cursor()
    
    try:
        content = request.form.get('content', '').strip()
        parent_comment_id = request.form.get('parent_comment_id') or None  # 대댓글인 경우
        
        if not content:
            return jsonify({'success': False, 'message': '내용을 입력해주세요'}), 400
        
        # 로그인 여부 확인
        if 'user_id' in session:
            # 로그인 유저
            author = session.get('user_name', '회원')
            user_id = session.get('user_id')
            password_hash = None
            ip_hash = None
            author_ip = None
        else:
            # 비로그인 유저
            author = (request.form.get('author') or '').strip()[:100] or ANON_NAME
            password = request.form.get('password', '').strip()
            
            if not password:
                return jsonify({'success': False, 'message': '비밀번호를 입력해주세요'}), 400
            
            user_id = None
            password_hash = hash_password(password)
            ip_hash = hash_ip(get_client_ip())
            author_ip = get_client_ip()
        
        # 글쓴이 댓글인지 판단 (회원: 회원 ID / 비회원: 같은 브라우저·같은 IP·같은 비밀번호+IP 앞 두 자리)
        cur.execute("SELECT user_id, author_ip, password_hash FROM community.posts WHERE id = %s", (post_id,))
        target = cur.fetchone()
        if not target:
            return "게시글을 찾을 수 없습니다", 404
        if user_id:
            is_op = bool(target['user_id']) and target['user_id'] == user_id
        elif target['user_id']:
            is_op = False
        else:
            is_op = (post_id in session.get('my_posts', [])
                     or _anon_op_match(target['author_ip'], target['password_hash'], author_ip, password_hash))

        # 답글이면: 폼에서 온 값은 '바로 위 대상 댓글' → 원댓글 묶음(parent)과 대상(reply_to)으로 나눠 저장
        ensure_reply_to_column(cur)
        reply_to_id = None
        if parent_comment_id:
            try:
                target_id = int(parent_comment_id)
            except (TypeError, ValueError):
                return jsonify({'success': False, 'message': '잘못된 요청입니다'}), 400
            cur.execute("SELECT id, parent_comment_id FROM community.comments WHERE id = %s AND post_id = %s",
                        (target_id, post_id))
            target_cmt = cur.fetchone()
            if not target_cmt:
                return jsonify({'success': False, 'message': '답글을 달 댓글을 찾을 수 없습니다'}), 404
            reply_to_id = target_cmt['id']
            parent_comment_id = target_cmt['parent_comment_id'] or target_cmt['id']

        # 댓글 삽입
        cur.execute("""
            INSERT INTO community.comments 
            (post_id, author, content, user_id, password_hash, ip_hash, author_ip, parent_comment_id, reply_to_id, created_at, is_op)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING id
        """, (post_id, author, content, user_id, password_hash, ip_hash, author_ip, parent_comment_id, reply_to_id, datetime.now(pytz.UTC), is_op))
        new_comment_id = cur.fetchone()['id']

        conn.commit()

        # 비회원: 이 브라우저에 '내가 쓴 댓글' 기록 (답글 알림용, 최근 100개)
        if not user_id:
            my_comments = [cid for cid in session.get('my_comments', []) if cid != new_comment_id]
            session['my_comments'] = (my_comments + [new_comment_id])[-100:]
            session.permanent = True
        # 방금 쓴 댓글 위치로 이동
        return redirect(url_for('community_post', post_id=post_id) + f'#c-{new_comment_id}')
        
    except Exception as e:
        conn.rollback()
        print(f"[오류] {request.path}: {e}")  # 자세한 내용은 서버 로그에만
        return jsonify({'success': False, 'message': '댓글 작성 중 오류 발생'}), 500
    finally:
        cur.close()
        conn.close()

@app.route('/community/post/<int:post_id>/delete', methods=['POST'])
def delete_post(post_id):
    """게시글 삭제 (Soft Delete)"""
    conn = get_db_connection()
    cur = conn.cursor()
    
    try:
        # 게시글 조회
        cur.execute("SELECT password_hash, user_id FROM community.posts WHERE id = %s", (post_id,))
        post = cur.fetchone()
        
        if not post:
            cur.close()
            conn.close()
            return jsonify({'success': False, 'message': '게시글을 찾을 수 없습니다'}), 404
        
        # 권한 확인
        deleted_by = None
        if post['user_id']:
            # 로그인 유저가 작성한 글: 세션 user_id 확인
            if 'user_id' not in session or session['user_id'] != post['user_id']:
                cur.close()
                conn.close()
                return jsonify({'success': False, 'message': '본인이 작성한 글만 삭제할 수 있습니다'}), 403
            deleted_by = session.get('user_id')
        else:
            # 비로그인 유저가 작성한 글: 비밀번호 확인
            password = request.form.get('password', '')
            if not verify_password(password, post['password_hash']):
                cur.close()
                conn.close()
                return jsonify({'success': False, 'message': '비밀번호가 일치하지 않습니다'}), 403
        
        # Soft Delete: is_deleted를 true로 설정
        cur.execute("""
            UPDATE community.posts 
            SET is_deleted = true, 
                deleted_at = CURRENT_TIMESTAMP,
                deleted_by = %s
            WHERE id = %s
        """, (deleted_by, post_id))
        
        conn.commit()
        return jsonify({'success': True, 'message': '게시글이 삭제되었습니다'})
        
    except Exception as e:
        conn.rollback()
        print(f"[오류] {request.path}: {e}")  # 자세한 내용은 서버 로그에만
        return jsonify({'success': False, 'message': '삭제 중 오류가 발생했습니다'}), 500
    finally:
        cur.close()
        conn.close()
        
@app.route('/community/post/<int:post_id>/toggle_notice', methods=['POST'])
@admin_required
def toggle_notice(post_id):
    """관리자 전용: 공지글 고정/해제"""
    conn = get_db_connection()
    cur = conn.cursor()
    
    try:
        # 게시글 조회
        cur.execute("SELECT is_notice, user_id FROM community.posts WHERE id = %s", (post_id,))
        post = cur.fetchone()
        
        if not post:
            return jsonify({'success': False, 'message': '게시글을 찾을 수 없습니다'}), 404
        
        # 관리자가 작성한 글만 공지로 설정 가능
        if post['user_id'] != session.get('user_id'):
            return jsonify({'success': False, 'message': '본인이 작성한 글만 공지로 설정할 수 있습니다'}), 403
        
        # is_notice 토글
        new_notice_status = not post['is_notice']
        cur.execute("""
            UPDATE community.posts 
            SET is_notice = %s 
            WHERE id = %s
        """, (new_notice_status, post_id))
        
        conn.commit()
        
        message = '공지글로 고정되었습니다' if new_notice_status else '공지글 고정이 해제되었습니다'
        return jsonify({'success': True, 'message': message, 'is_notice': new_notice_status})
        
    except Exception as e:
        conn.rollback()
        print(f"[오류] {request.path}: {e}")  # 자세한 내용은 서버 로그에만
        return jsonify({'success': False, 'message': '오류가 발생했습니다'}), 500
    finally:
        cur.close()
        conn.close()        


@app.route('/community/post/<int:post_id>/admin_delete', methods=['POST'])
@admin_required
def admin_delete_post(post_id):
    """관리자 전용 게시글 삭제 (Soft Delete)"""
    conn = get_db_connection()
    cur = conn.cursor()
    
    try:
        # 게시글 존재 확인
        cur.execute("SELECT id FROM community.posts WHERE id = %s", (post_id,))
        post = cur.fetchone()
        
        if not post:
            return jsonify({'success': False, 'message': '게시글을 찾을 수 없습니다'}), 404
        
        # Soft Delete: is_deleted를 true로 설정
        cur.execute("""
            UPDATE community.posts 
            SET is_deleted = true, 
                deleted_at = CURRENT_TIMESTAMP,
                deleted_by = %s
            WHERE id = %s
        """, (session.get('user_id'), post_id))
        
        conn.commit()
        return jsonify({'success': True, 'message': '게시글이 삭제되었습니다'})
        
    except Exception as e:
        conn.rollback()
        print(f"[오류] {request.path}: {e}")  # 자세한 내용은 서버 로그에만
        return jsonify({'success': False, 'message': '삭제 중 오류가 발생했습니다'}), 500
    finally:
        cur.close()
        conn.close()

@app.route('/admin/ban_ip', methods=['POST'])
@admin_required
def admin_ban_ip():
    """비회원 글/댓글 작성자 IP 차단 (+ 선택 시 그 IP의 글·댓글 일괄 삭제)"""
    data = request.get_json(silent=True) or {}
    table = {'post': 'community.posts', 'comment': 'community.comments'}.get(data.get('type'))
    target_id = data.get('id')
    purge = bool(data.get('purge'))
    if not table or not target_id:
        return jsonify({'success': False, 'message': '잘못된 요청입니다'}), 400

    conn = get_db_connection()
    cur = conn.cursor()
    try:
        cur.execute(f"SELECT author_ip FROM {table} WHERE id = %s", (target_id,))
        row = cur.fetchone()
        ip = row['author_ip'] if row else None
        if not ip:
            return jsonify({'success': False, 'message': '회원 글이거나 IP 정보가 없습니다'}), 400

        cur.execute("""
            INSERT INTO community.banned_ips (ip)
            SELECT %s WHERE NOT EXISTS (SELECT 1 FROM community.banned_ips WHERE ip = %s)
        """, (ip, ip))

        removed = 0
        if purge:
            for t in ('community.posts', 'community.comments'):
                cur.execute(f"""
                    UPDATE {t} SET is_deleted = true, deleted_at = CURRENT_TIMESTAMP, deleted_by = %s
                    WHERE author_ip = %s AND is_deleted = false
                """, (session.get('user_id'), ip))
                removed += cur.rowcount

        conn.commit()
        msg = 'IP를 차단했습니다.' + (f' (글·댓글 {removed}개 삭제)' if purge else '')
        return jsonify({'success': True, 'message': msg})
    except Exception as e:
        conn.rollback()
        print(f"[오류] {request.path}: {e}")  # 자세한 내용은 서버 로그에만
        return jsonify({'success': False, 'message': '오류가 발생했습니다'}), 500
    finally:
        cur.close()
        conn.close()

@app.route('/community/comment/<int:comment_id>/admin_delete', methods=['POST'])
@admin_required
def admin_delete_comment(comment_id):
    """관리자 전용 댓글 삭제 (Soft Delete)"""
    conn = get_db_connection()
    cur = conn.cursor()
    
    try:
        # 댓글 존재 확인
        cur.execute("SELECT id, post_id FROM community.comments WHERE id = %s", (comment_id,))
        comment = cur.fetchone()
        
        if not comment:
            return jsonify({'success': False, 'message': '댓글을 찾을 수 없습니다'}), 404
        
        # Soft Delete: is_deleted를 true로 설정
        cur.execute("""
            UPDATE community.comments 
            SET is_deleted = true, 
                deleted_at = CURRENT_TIMESTAMP,
                deleted_by = %s
            WHERE id = %s
        """, (session.get('user_id'), comment_id))
        
        conn.commit()
        return jsonify({
            'success': True, 
            'message': '댓글이 삭제되었습니다',
            'post_id': comment['post_id']
        })
        
    except Exception as e:
        conn.rollback()
        print(f"[오류] {request.path}: {e}")  # 자세한 내용은 서버 로그에만
        return jsonify({'success': False, 'message': '삭제 중 오류가 발생했습니다'}), 500
    finally:
        cur.close()
        conn.close()


@app.route('/community/comment/<int:comment_id>/delete', methods=['POST'])
def delete_comment(comment_id):
    """댓글 삭제 (Soft Delete)"""
    conn = get_db_connection()
    cur = conn.cursor()
    
    try:
        # 댓글 조회
        cur.execute("SELECT password_hash, post_id, user_id FROM community.comments WHERE id = %s", (comment_id,))
        comment = cur.fetchone()
        
        if not comment:
            cur.close()
            conn.close()
            return jsonify({'success': False, 'message': '댓글을 찾을 수 없습니다'}), 404
        
        # 권한 확인
        deleted_by = None
        if comment['user_id']:
            # 로그인 유저가 작성한 댓글: 세션 user_id 확인
            if 'user_id' not in session or session['user_id'] != comment['user_id']:
                cur.close()
                conn.close()
                return jsonify({'success': False, 'message': '본인이 작성한 댓글만 삭제할 수 있습니다'}), 403
            deleted_by = session.get('user_id')
        else:
            # 비로그인 유저가 작성한 댓글: 비밀번호 확인
            password = request.form.get('password', '')
            if not verify_password(password, comment['password_hash']):
                cur.close()
                conn.close()
                return jsonify({'success': False, 'message': '비밀번호가 일치하지 않습니다'}), 403
        
        # Soft Delete: is_deleted를 true로 설정
        cur.execute("""
            UPDATE community.comments 
            SET is_deleted = true, 
                deleted_at = CURRENT_TIMESTAMP,
                deleted_by = %s
            WHERE id = %s
        """, (deleted_by, comment_id))
        
        conn.commit()
        return jsonify({'success': True, 'message': '댓글이 삭제되었습니다', 'post_id': comment['post_id']})
        
    except Exception as e:
        conn.rollback()
        print(f"[오류] {request.path}: {e}")  # 자세한 내용은 서버 로그에만
        return jsonify({'success': False, 'message': '삭제 중 오류가 발생했습니다'}), 500
    finally:
        cur.close()
        conn.close()


@app.route('/community/post/<int:post_id>/edit')
def edit_post_page(post_id):
    """게시글 수정 페이지"""
    conn = get_db_connection()
    cur = conn.cursor()
    
    # 게시글 조회
    cur.execute("SELECT * FROM community.posts WHERE id = %s", (post_id,))
    post = cur.fetchone()
    
    if not post:
        cur.close()
        conn.close()
        return redirect('/community')
    
    # 권한 확인
    if post['user_id']:
        # 로그인 유저가 작성한 글: 세션 user_id 확인
        if 'user_id' not in session or session['user_id'] != post['user_id']:
            cur.close()
            conn.close()
            alert_message = "본인이 작성한 글만 수정할 수 있습니다"
            return f"<script>alert('{alert_message}'); window.location='/community/post/{post_id}';</script>"
    else:
        # 비로그인 유저가 작성한 글: 비밀번호 확인을 통과했는지 세션으로 확인
        if session.get('edit_auth') != post_id:
            cur.close()
            conn.close()
            return redirect(f'/community/post/{post_id}')
    
    cur.close()
    conn.close()
    
    post['content'] = clean_post_html(post.get('content'))  # 에디터에 넣기 전 정화
    return render_template('community_edit.html', post=post)


@app.route('/community/post/<int:post_id>/edit/auth', methods=['POST'])
def edit_post_auth(post_id):
    """비로그인 글 수정 전 비밀번호 확인 (비밀번호가 주소창에 남지 않도록 POST로 받음)"""
    password = request.form.get('password', '')
    conn = get_db_connection()
    try:
        cur = conn.cursor()
        cur.execute("SELECT password_hash, user_id FROM community.posts WHERE id = %s", (post_id,))
        post = cur.fetchone()
    finally:
        conn.close()

    if post and not post['user_id'] and post['password_hash'] and verify_password(password, post['password_hash']):
        session['edit_auth'] = post_id
        return redirect(f'/community/post/{post_id}/edit')
    return """
        <script>
            alert('비밀번호가 일치하지 않습니다');
            window.location='/community/post/""" + str(post_id) + """';
        </script>
    """


@app.route('/community/post/<int:post_id>/edit', methods=['POST'])
def edit_post_submit(post_id):
    """게시글 수정 처리"""
    category = request.form.get('category')
    title = request.form.get('title')
    content = clean_post_html(request.form.get('content') or '')  # 허용된 HTML만 저장
    is_admin = session.get('user_role') == 'admin'
    if category not in COMMUNITY_CATEGORIES and not (category == '업데이트' and is_admin):
        return redirect(f'/community/post/{post_id}')
    title = (title or '').strip()[:200]
    if not title or not content.strip():
        return redirect(f'/community/post/{post_id}')
    
    conn = get_db_connection()
    cur = conn.cursor()
    
    try:
        # 게시글 조회
        cur.execute("SELECT password_hash, user_id FROM community.posts WHERE id = %s", (post_id,))
        post = cur.fetchone()
        
        if not post:
            cur.close()
            conn.close()
            return "게시글을 찾을 수 없습니다", 404
        
        # 권한 확인
        if post['user_id']:
            # 로그인 유저가 작성한 글: 세션 user_id 확인
            if 'user_id' not in session or session['user_id'] != post['user_id']:
                cur.close()
                conn.close()
                return """
                    <script>
                        alert('본인이 작성한 글만 수정할 수 있습니다');
                        window.location='/community/post/""" + str(post_id) + """';
                    </script>
                """
        else:
            # 비로그인 유저가 작성한 글: 비밀번호 확인 통과 여부(세션) 확인
            if session.get('edit_auth') != post_id:
                cur.close()
                conn.close()
                return """
                    <script>
                        alert('수정 권한이 만료되었습니다. 글에서 수정 버튼을 다시 눌러주세요');
                        window.location='/community/post/""" + str(post_id) + """';
                    </script>
                """
        
        # 게시글 수정
        cur.execute("""
            UPDATE community.posts 
            SET category = %s, title = %s, content = %s, preview = %s 
            WHERE id = %s
        """, (category, title, content, make_post_preview(content), post_id))
        
        conn.commit()
        session.pop('edit_auth', None)  # 수정 완료 후 허가 해제
        return redirect(f'/community/post/{post_id}')
        
    except Exception as e:
        conn.rollback()
        print(f"[오류] {request.path}: {e}")  # 자세한 내용은 서버 로그에만
        return f"""
            <script>
                alert('수정 중 오류가 발생했습니다');
                history.back();
            </script>
        """, 500
    finally:
        cur.close()
        conn.close()


@app.route('/search') 
def search():
    """1페이지: 검색 페이지"""
    conn = get_db_connection()
    try:
        cur = conn.cursor()
        
        # 모든 시즌 가져오기 (is_new: 추가된 지 10일 이내 → 시즌 선택에 NEW 표시)
        cur.execute("""
            SELECT season_id, season_name, season_img_url,
                   COALESCE(created_at >= NOW() - INTERVAL '10 days', FALSE) AS is_new
            FROM seasons
        """)
        all_seasons = cur.fetchall()
        
        seasons_dict = {s['season_id']: s for s in all_seasons}
        
        ordered_seasons = []
        for sid in SEASON_ORDER:
            if sid in seasons_dict:
                ordered_seasons.append(seasons_dict[sid])
        
        cur.execute("SELECT position FROM positions ORDER BY position")
        positions = [row['position'] for row in cur.fetchall()]
        
        cur.execute("""
            SELECT nation_name 
            FROM nation_teamcolors 
            ORDER BY nation_name COLLATE "C"
        """)
        nation_data = [row['nation_name'] for row in cur.fetchall()]
        nations_old = nation_data
        nation_teamcolors = nation_data
        
        cur.execute('SELECT club_name FROM club_teamcolors ORDER BY club_name COLLATE "C"')
        club_teamcolors = [row['club_name'] for row in cur.fetchall()]
        
        cur.execute('SELECT name FROM special_teamcolors ORDER BY name COLLATE "C"')
        trait_teamcolors = [row['name'] for row in cur.fetchall()]
        
        cur.execute("SELECT trait_name FROM player_traits WHERE trait_type = 'new' ORDER BY trait_name")
        new_traits = [row['trait_name'] for row in cur.fetchall()]
        
        cur.execute("SELECT trait_name FROM player_traits WHERE trait_type = 'normal' ORDER BY trait_name")
        normal_traits = [row['trait_name'] for row in cur.fetchall()]
        
        cur.close()
    finally:
        conn.close()
    
    return render_template('search.html', 
                         seasons=ordered_seasons,
                         positions=positions,
                         nations=nations_old,
                         nation_teamcolors=nation_teamcolors,
                         club_teamcolors=club_teamcolors,
                         trait_teamcolors=trait_teamcolors,
                         new_traits=new_traits,
                         normal_traits=normal_traits)

@app.route('/api/search_results')
def api_search_results():
    """검색 결과 API (JSON 반환)"""
    conn = get_db_connection()
    try:
        cur = conn.cursor()
        
        player_name_raw = request.args.get('player_name', '')
        player_names = [name.strip() for name in player_name_raw.split(',') if name.strip()]
        selected_seasons = request.args.getlist('seasons')
        selected_positions = request.args.getlist('positions')
        min_ovr = request.args.get('min_ovr', '')
        max_ovr = request.args.get('max_ovr', '')
        min_salary = request.args.get('min_salary', '')
        max_salary = request.args.get('max_salary', '')
        preferred_foot = request.args.get('preferred_foot', '')
        weak_foot_min = request.args.get('weak_foot_min', '')
        min_height = request.args.get('min_height', '')
        max_height = request.args.get('max_height', '')
        min_weight = request.args.get('min_weight', '')
        max_weight = request.args.get('max_weight', '')
        selected_body_types = request.args.getlist('body_types')
        new_trait_list = [t for t in request.args.getlist('new_traits') if t]
        normal_trait_list = [t for t in request.args.getlist('normal_traits') if t]
        nation_team_color = request.args.get('nation_team_color', '')
        club_team_color_1 = request.args.get('club_team_color_1', '')
        club_team_color_2 = request.args.get('club_team_color_2', '')
        trait_team_color = request.args.get('trait_team_color', '')

        per_page = 200

        search_conditions, search_params = build_search_conditions(
            player_names, selected_seasons, selected_positions, min_ovr, max_ovr,
            min_salary, max_salary, preferred_foot, weak_foot_min, min_height, max_height,
            min_weight, max_weight, selected_body_types, [], nation_team_color,
            club_team_color_1, club_team_color_2, trait_team_color, False,
            new_trait_list, normal_trait_list
        )

        count_query = "SELECT COUNT(*) FROM player_cards WHERE 1=1" + search_conditions
        cur.execute(count_query, search_params)
        total_count = cur.fetchone()['count']
        
        teamcolor_info = None
        if trait_team_color:
            cur.execute(
                "SELECT name, min_count, stat1_name, stat1_value, stat2_name, stat2_value, "
                "stat3_name, stat3_value, stat4_name, stat4_value "
                "FROM teamcolor_effects WHERE name = %s AND type = '특성'",
                (trait_team_color,)
            )
            effect = cur.fetchone()
            if effect:
                stats = []
                for i in range(1, 5):
                    stat_name = effect[f'stat{i}_name']
                    stat_value = effect[f'stat{i}_value']
                    if stat_name and stat_value is not None:
                        stats.append({'name': stat_name, 'value': stat_value})
                teamcolor_info = {
                    'name': effect['name'],
                    'min_count': effect['min_count'],
                    'stats': stats
                }

        query = """
        SELECT spid, player_name, season_name, overall, position,
               COALESCE(full_data->'image_info'->>'mini_faceon', full_data->'image_info'->>'mini_faceon_high') as image,
               full_data->'image_info'->>'mini_faceon_high' as image_high,
               full_data->'image_info'->>'season_img' as season_img,
               full_data->'game_info'->>'salary' as salary,
               full_data->'basic_info'->>'nation' as nation,
               full_data->'stats_info'->'main_overall'->'preferred_positions' as preferred_positions,
               full_data->'game_info'->>'preferred_foot' as preferred_foot,
               full_data->'game_info'->>'weak_foot' as weak_foot,
               full_data->'basic_info'->>'height' as height,
               full_data->'basic_info'->>'weight' as weight,
               full_data->'basic_info'->>'body_type' as body_type,
               full_data->'game_info'->>'skill_moves' as skill_moves,
               full_data->'game_info'->'traits' as traits,
               boost_change
        FROM player_cards
        WHERE 1=1
        """ + search_conditions + """
        ORDER BY overall DESC, player_name
        LIMIT %s OFFSET %s
        """

        cur.execute(query, search_params + [per_page, 0])
        cards = cur.fetchall()
        cur.close()
    finally:
        conn.close()

    return jsonify({
        'total_count': total_count,
        'is_limited': total_count > per_page,
        'cards': [dict(c) for c in cards],
        'teamcolor_info': teamcolor_info
    })

    
    
@app.route('/compare/<int:spid1>/<int:spid2>')
def compare_cards(spid1, spid2):
    """카드 비교 페이지"""
    conn = get_db_connection()
    cur = conn.cursor()
    
    # 두 카드의 전체 데이터 조회 (card_detail.html과 동일한 방식)
    cur.execute("""
        SELECT pc.*, 
               pc.full_data->'basic_info' as basic_info,
               pc.full_data->'game_info' as game_info,
               pc.full_data->'stats_info' as stats_info,
               pc.full_data->'image_info' as image_info,
               cp.bp1, cp.bp2, cp.bp3, cp.bp4, cp.bp5, cp.bp6, cp.bp7,
               cp.bp8, cp.bp9, cp.bp10, cp.bp11, cp.bp12, cp.bp13
        FROM player_cards pc
        LEFT JOIN card_prices cp ON pc.spid = cp.spid
        WHERE pc.spid IN (%s, %s)
        ORDER BY pc.spid = %s DESC
    """, (spid1, spid2, spid1))
    
    cards = cur.fetchall()

    # 같은 카드끼리 비교: DB에서 1장만 나오므로 복사해서 양쪽에 사용
    if spid1 == spid2 and len(cards) == 1:
        cards = [cards[0], dict(cards[0])]

    if len(cards) != 2:
        cur.close()
        conn.close()
        return "카드를 찾을 수 없습니다", 404

    cur.execute("SELECT full_data FROM card_price_history WHERE spid = %s", (spid1,))
    ph1_row = cur.fetchone()
    price_history1 = ph1_row['full_data'] if ph1_row else None

    cur.execute("SELECT full_data FROM card_price_history WHERE spid = %s", (spid2,))
    ph2_row = cur.fetchone()
    price_history2 = ph2_row['full_data'] if ph2_row else None

    cur.close()
    conn.close()

    name1 = cards[0]['player_name']
    name2 = cards[1]['player_name']
    season1 = cards[0]['season_name']
    season2 = cards[1]['season_name']
    og_title = f"FCOnQ : {season1} - {name1} VS {season2} - {name2}"
    og_description = f"{name1}과 {name2}의 능력치를 비교해보세요!"

    return render_template('compare.html', card1=cards[0], card2=cards[1],
                           price_history1=price_history1, price_history2=price_history2,
                           og_title=og_title, og_description=og_description)
    
    
@app.route('/card/<int:spid>')
def card_detail(spid):
    """3페이지: 카드 상세 정보"""
    conn = get_db_connection()
    cur = conn.cursor()
    try:
        # card_prices 테이블 JOIN 추가
        cur.execute("""
            SELECT pc.*, 
                   pc.full_data->'basic_info' as basic_info,
                   pc.full_data->'game_info' as game_info,
                   pc.full_data->'stats_info' as stats_info,
                   pc.full_data->'image_info' as image_info,
                   cp.bp1, cp.bp2, cp.bp3, cp.bp4, cp.bp5, cp.bp6, cp.bp7,
                   cp.bp8, cp.bp9, cp.bp10, cp.bp11, cp.bp12, cp.bp13
            FROM player_cards pc
            LEFT JOIN card_prices cp ON pc.spid = cp.spid
            WHERE pc.spid = %s
        """, (spid,))
        
        card = cur.fetchone()

        POSITION_ORDER = ['ST', 'W', 'CF', 'CAM', 'M', 'CM', 'CDM', 'WB', 'B', 'CB', 'SW', 'GK']

        # 요약 스탯 순서 추가
        if card and card['stats_info']['main_overall']['card_position'] == 'GK':
            SUMMARY_ORDER = ['다이빙', '핸들링', '킥', '반응속도', '스피드', '위치선정']
            # 골키퍼용 세부 스탯 순서
            DETAILED_ORDER = [
                'GK 다이빙', 'GK 핸들링', 'GK 킥', 'GK 반응속도', 'GK 위치 선정',
                '속력', '가속력', '골 결정력', '슛 파워', '중거리 슛', '위치 선정', '발리슛',
                '페널티 킥', '짧은 패스', '시야', '크로스', '긴 패스', '프리킥', '커브',
                '드리블', '볼 컨트롤', '민첩성', '밸런스', '반응 속도', '대인 수비', '태클',
                '가로채기', '헤더', '슬라이딩 태클', '몸싸움', '스태미너', '적극성', '점프', '침착성'
            ]
        else:
            SUMMARY_ORDER = ['스피드', '슛', '패스', '드리블', '수비', '피지컬']
            # 필드 플레이어용 세부 스탯 순서
            DETAILED_ORDER = [
                '속력', '가속력', '골 결정력', '슛 파워', '중거리 슛', '위치 선정', '발리슛',
                '페널티 킥', '짧은 패스', '시야', '크로스', '긴 패스', '프리킥', '커브',
                '드리블', '볼 컨트롤', '민첩성', '밸런스', '반응 속도', '대인 수비', '태클',
                '가로채기', '헤더', '슬라이딩 태클', '몸싸움', '스태미너', '적극성', '점프',
                '침착성', 'GK 다이빙', 'GK 핸들링', 'GK 킥', 'GK 반응속도', 'GK 위치 선정'
            ]
        
        # 가격 추세 데이터 조회
        cur.execute("""
            SELECT full_data FROM card_price_history WHERE spid = %s
        """, (spid,))
        price_history = cur.fetchone()
        price_history_data = price_history['full_data'] if price_history else None
                # 해당 선수가 속한 특성 팀컬러 (선수 기준 = spid 뒤 6자리)
        cur.execute("""
            SELECT DISTINCT sc.name, te.image_url, te.min_count,
                   te.stat1_name, te.stat1_value, te.stat2_name, te.stat2_value,
                   te.stat3_name, te.stat3_value, te.stat4_name, te.stat4_value
            FROM special_teamcolor_players scp
            JOIN special_teamcolors sc ON scp.teamcolor_id = sc.id
            LEFT JOIN teamcolor_effects te ON te.name = sc.name AND te.type = '특성'
            WHERE scp.player_id = %s
            ORDER BY sc.name
        """, (str(spid)[-6:],))
        trait_teamcolors = []
        for r in cur.fetchall():
            groups = []  # 같은 수치 스탯끼리 묶기
            for i in range(1, 5):
                n, v = r[f'stat{i}_name'], r[f'stat{i}_value']
                if n and v is not None:
                    g = next((g for g in groups if g['value'] == v), None)
                    if g:
                        g['names'].append(n)
                    else:
                        groups.append({'value': v, 'names': [n]})
            trait_teamcolors.append({
                'name': r['name'], 'image_url': r['image_url'],
                'min_count': r['min_count'], 'stats': groups
            })
            
# 선수 후기 (카드 상세 '선수 후기' 탭용)
        if session.get('user_role') == 'admin':
            cur.execute("""
                SELECT * FROM player_reviews
                WHERE spid = %s
                ORDER BY parent_comment_id NULLS FIRST, created_at DESC
            """, (spid,))
        else:
            cur.execute("""
                SELECT * FROM player_reviews
                WHERE spid = %s AND is_deleted = false
                ORDER BY parent_comment_id NULLS FIRST, created_at DESC
            """, (spid,))
        reviews = cur.fetchall()
        kst = pytz.timezone('Asia/Seoul')
        for review in reviews:
            if review['created_at']:
                review['created_at'] = review['created_at'].replace(tzinfo=pytz.UTC).astimezone(kst)
            review['ip_display'] = format_ip_display(review.get('author_ip'))            
        # 빠른 평가 (헤더 아래 평가 줄): 실패해도 카드 페이지는 그대로 뜨게
        try:
            card_rating = get_card_rating_summary(cur, spid)
        except Exception:
            conn.rollback()
            card_rating = {'avg': None, 'count': 0}
    finally:
        cur.close()
        conn.close()
    
    if not card:
        return "카드를 찾을 수 없습니다", 404
    
    player_name = card['player_name'] if card else '선수'
    season_name = card['season_name'] if card else ''
    position = card['stats_info']['main_overall']['card_position'] if card else ''
    # ── 검색 결과 / 카톡 공유용 문구 ──
    card_label = f"{season_name}-{player_name}"
    seo_title = f"{card_label} - FCOnQ"
    seo_description = (f"FC온라인 : {card_label}의 능력치, 최신 시세, 팀컬러, 유저 후기 등 "
                       f"상세 정보를 쉽고 간편하게 확인해보세요.")
    og_title = f"FCOnQ : {card_label} 상세 DB 정보"
    og_description = "스탯 · 시세 · 팀컬러 · 특성 팀컬러 · 후기"
    
    return render_template('card_detail.html', card=card, 
                                               position_order=POSITION_ORDER,
                                               summary_order=SUMMARY_ORDER,
                                               detailed_order=DETAILED_ORDER,
                                               price_history=price_history_data,
                                               trait_teamcolors=trait_teamcolors,
                                               reviews=reviews,
                                               card_rating=card_rating,
                                               og_title=og_title,
                                               og_description=og_description,
                                               seo_title=seo_title,
                                               seo_description=seo_description)

@app.route('/test')
def test_db():
    """DB 연결 테스트 페이지"""
    conn = get_db_connection()
    cur = conn.cursor()
    
    # 간단한 테스트 쿼리들
    results = {}
    
    # 1. player_cards 테이블 확인
    cur.execute("SELECT COUNT(*) as count FROM player_cards")
    results['total_cards'] = cur.fetchone()['count']
    
    # 2. 샘플 데이터 5개 가져오기
    cur.execute("""
        SELECT spid, player_name, season_name, overall, position 
        FROM player_cards 
        LIMIT 5
    """)
    results['sample_cards'] = cur.fetchall()
    
    # 3. 시즌 정보 확인
    cur.execute("SELECT COUNT(*) as count FROM seasons")
    results['total_seasons'] = cur.fetchone()['count']
    
    # 4. 컬럼 확인
    cur.execute("""
        SELECT column_name 
        FROM information_schema.columns 
        WHERE table_name = 'player_cards'
    """)
    results['columns'] = [row['column_name'] for row in cur.fetchall()]
    
    cur.close()
    conn.close()
    
    return jsonify(results)


    
    
# ===== 스쿼드 메이커 ↔ 커뮤니티 연결: 최근 팀평 요청 글 =====
SQUAD_REQ_DAYS = 28      # 최근 며칠 이내 글만
SQUAD_REQ_LIMIT = 5      # 보여줄 개수
_squad_req_cache = {}    # {팀컬러: (시각, 결과)} 1분 캐시


@app.route('/api/squad_requests')
def squad_requests():
    """스쿼드 카테고리 + 이미지 글 중 최근 3개. 팀컬러(tc)를 주면 제목이 [팀컬러 …]인 글을 먼저"""
    tc = (request.args.get('tc') or '').strip()[:40]
    hit = _squad_req_cache.get(tc)
    if hit and time.time() - hit[0] < 60:
        return jsonify({'success': True, 'posts': hit[1]})

    conn = get_db_connection()
    cur = conn.cursor()
    try:
        since = datetime.now(pytz.UTC) - timedelta(days=SQUAD_REQ_DAYS)
        base = """
            SELECT p.id, p.title,
                   (SELECT COUNT(*) FROM community.comments c
                    WHERE c.post_id = p.id AND c.is_deleted = false) AS comment_count
            FROM community.posts p
            WHERE p.category = '스쿼드' AND p.is_deleted = false
              AND POSITION('<img' IN p.content) > 0
              AND p.created_at >= %s
        """
        posts = []
        if tc:
            # 제목이 "[레알 마드리드 · …" 또는 "[레알 마드리드]" 로 시작하는 글
            like_tc = tc.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')
            cur.execute(base + " AND (p.title LIKE %s OR p.title LIKE %s) ORDER BY p.created_at DESC LIMIT %s",
                        (since, f'[{like_tc} ·%', f'[{like_tc}]%', SQUAD_REQ_LIMIT))
            posts = cur.fetchall()
        if len(posts) < SQUAD_REQ_LIMIT:
            have = [p['id'] for p in posts] or [0]
            cur.execute(base + " AND p.id <> ALL(%s::int[]) ORDER BY p.created_at DESC LIMIT %s",
                        (since, have, SQUAD_REQ_LIMIT - len(posts)))
            posts += cur.fetchall()
        result = [{'id': p['id'], 'title': p['title'], 'comments': p['comment_count'],
                   'same_tc': bool(tc) and (p['title'] or '').startswith(f'[{tc}')} for p in posts]
        _squad_req_cache[tc] = (time.time(), result)
        if len(_squad_req_cache) > 300:
            _squad_req_cache.clear()
        return jsonify({'success': True, 'posts': result})
    except Exception as e:
        conn.rollback()
        print(f"[오류] {request.path}: {e}")  # 자세한 내용은 서버 로그에만
        return jsonify({'success': False, 'message': '오류가 발생했습니다'}), 500
    finally:
        cur.close()
        conn.close()


# ===== 스쿼드 한 번 탭 평가: 스쿼드 카테고리 + 이미지가 있는 글에만 =====
SQUAD_RATE_LABELS = ['좋아요', '무난해요', '보완 필요']   # 1, 2, 3
_squad_rate_ready = False


def ensure_squad_rate_table(cur):
    """평가 기록 테이블 (서버 켜진 뒤 한 번만 확인)"""
    global _squad_rate_ready
    if _squad_rate_ready:
        return
    cur.execute("""
        CREATE TABLE IF NOT EXISTS community.squad_ratings (
            id          SERIAL PRIMARY KEY,
            post_id     INTEGER NOT NULL,
            voter_key   TEXT NOT NULL,
            rating      SMALLINT NOT NULL,
            created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE (post_id, voter_key)
        )
    """)
    cur.connection.commit()   # 만든 테이블이 확실히 남도록 바로 저장
    _squad_rate_ready = True


def squad_rate_voter_key():
    """한 사람 한 번: 로그인은 회원 번호, 비로그인은 IP(해시)"""
    if session.get('user_id'):
        return f"u:{session['user_id']}"
    return "ip:" + hash_ip(get_client_ip())


def squad_rate_eligible(post):
    return (post.get('category') == '스쿼드' and not post.get('is_deleted')
            and '<img' in (post.get('content') or ''))


def squad_rate_summary(cur, post_id, voter_key):
    cur.execute("""
        SELECT rating, COUNT(*) AS n FROM community.squad_ratings
        WHERE post_id = %s GROUP BY rating
    """, (post_id,))
    counts = [0, 0, 0]
    for r in cur.fetchall():
        if 1 <= r['rating'] <= 3:
            counts[r['rating'] - 1] = r['n']
    cur.execute("SELECT rating FROM community.squad_ratings WHERE post_id = %s AND voter_key = %s",
                (post_id, voter_key))
    mine = cur.fetchone()
    return {'counts': counts, 'total': sum(counts), 'my': mine['rating'] if mine else None,
            'labels': SQUAD_RATE_LABELS}


@app.route('/community/squad_rate/<int:post_id>/<int:choice>', methods=['POST'])
def squad_rate(post_id, choice):
    """스쿼드 글 한 번 탭 평가 (1 좋아요 / 2 무난해요 / 3 보완 필요)"""
    if choice not in (1, 2, 3):
        return jsonify({'success': False, 'message': '잘못된 요청입니다'}), 400
    conn = get_db_connection()
    cur = conn.cursor()
    try:
        ensure_squad_rate_table(cur)
        cur.execute("SELECT id, category, is_deleted, content FROM community.posts WHERE id = %s", (post_id,))
        post = cur.fetchone()
        if not post or not squad_rate_eligible(post):
            return jsonify({'success': False, 'message': '평가할 수 없는 글입니다'}), 400
        key = squad_rate_voter_key()
        cur.execute("""
            INSERT INTO community.squad_ratings (post_id, voter_key, rating)
            VALUES (%s, %s, %s)
            ON CONFLICT (post_id, voter_key) DO NOTHING
        """, (post_id, key, choice))
        already = cur.rowcount == 0
        conn.commit()
        data = squad_rate_summary(cur, post_id, key)
        data.update({'success': True, 'already': already})
        return jsonify(data)
    except Exception as e:
        conn.rollback()
        print(f"[오류] {request.path}: {e}")  # 자세한 내용은 서버 로그에만
        return jsonify({'success': False, 'message': '평가 중 오류가 발생했습니다'}), 500
    finally:
        cur.close()
        conn.close()


@app.route('/community/vote/<int:post_id>/<vote_type>', methods=['POST'])
def vote_post(post_id, vote_type):
    """게시글 추천/비추천"""
    if vote_type not in ['like', 'dislike']:
        return jsonify({'success': False, 'message': '잘못된 요청입니다'}), 400
    
    # IP 해시 생성 (Render 프록시 뒤라 remote_addr 대신 실제 접속자 IP)
    ip_hash = hash_ip(get_client_ip())
    
    conn = get_db_connection()
    cur = conn.cursor()
    
    try:
        # 이미 투표했는지 확인
        cur.execute("""
            SELECT vote_type FROM community.post_votes 
            WHERE post_id = %s AND ip_hash = %s
        """, (post_id, ip_hash))
        
        existing_vote = cur.fetchone()
        
        if existing_vote:
            return jsonify({
                'success': False, 
                'message': '이미 투표하셨습니다'
            }), 400
        
        # 투표 기록 저장
        cur.execute("""
            INSERT INTO community.post_votes (post_id, ip_hash, vote_type)
            VALUES (%s, %s, %s)
        """, (post_id, ip_hash, vote_type))
        
        # 게시글의 추천/비추천 수 업데이트
        if vote_type == 'like':
            cur.execute("""
                UPDATE community.posts 
                SET likes = likes + 1 
                WHERE id = %s
            """, (post_id,))
        else:
            cur.execute("""
                UPDATE community.posts 
                SET dislikes = dislikes + 1 
                WHERE id = %s
            """, (post_id,))
        
        # 순추천 계산 및 인기글 등록
        cur.execute("""
            UPDATE community.posts 
            SET is_popular = (likes - dislikes >= 5)
            WHERE id = %s
        """, (post_id,))
        
        conn.commit()
        
        # 업데이트된 정보 가져오기
        cur.execute("""
            SELECT likes, dislikes, (likes - dislikes) as net_votes 
            FROM community.posts 
            WHERE id = %s
        """, (post_id,))
        
        result = cur.fetchone()
        
        return jsonify({
            'success': True,
            'likes': result['likes'],
            'dislikes': result['dislikes'],
            'net_votes': result['net_votes']
        })
        
    except Exception as e:
        conn.rollback()
        print(f"[오류] {request.path}: {e}")  # 자세한 내용은 서버 로그에만
        return jsonify({'success': False, 'message': '오류가 발생했습니다'}), 500
    
    finally:
        cur.close()
        conn.close()    
    

@app.route('/player_review/<int:spid>')
def player_review(spid):
    """(통합) 예전 선수 후기 주소 → 카드 상세 '선수 후기' 탭으로 이동"""
    return redirect(url_for('card_detail', spid=spid) + '#review', code=301)


@app.route('/player_review/<spid>/write', methods=['POST'])
def write_player_review(spid):
    """선수 후기 작성 (로그인/비로그인)"""
    blocked = anon_write_block('review')
    if blocked:
        return blocked
    conn = get_db_connection()
    cur = conn.cursor()
    
    try:
        content = request.form.get('content', '').strip()
        rating = request.form.get('rating')
        rating = int(rating) if rating else None
        parent_comment_id = request.form.get('parent_comment_id') or None
        
        if not content:
            return jsonify({'success': False, 'message': '내용을 입력해주세요'}), 400
        
        # 로그인 여부 확인
        if 'user_id' in session:
            author = session.get('user_name', '회원')
            user_id = session.get('user_id')
            password_hash = None
            ip_hash = None
            author_ip = None
        else:
            author = (request.form.get('author') or '').strip()[:100] or ANON_NAME
            password = request.form.get('password', '').strip()
            
            if not password:
                return jsonify({'success': False, 'message': '비밀번호를 입력해주세요'}), 400
            
            user_id = None
            password_hash = hash_password(password)
            ip_hash = hash_ip(get_client_ip())
            author_ip = get_client_ip()
        
        # 후기 삽입
        cur.execute("""
            INSERT INTO player_reviews 
            (spid, author, content, rating, user_id, password_hash, ip_hash, author_ip, parent_comment_id, created_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """, (spid, author, content, rating, user_id, password_hash, ip_hash, author_ip, parent_comment_id, datetime.now(pytz.UTC)))
        
        conn.commit()
        return redirect(url_for('card_detail', spid=spid) + '#review')
        
    except Exception as e:
        conn.rollback()
        print(f"[오류] {request.path}: {e}")  # 자세한 내용은 서버 로그에만
        return jsonify({'success': False, 'message': '작성 중 오류가 발생했습니다'}), 500
    finally:
        cur.close()
        conn.close()


# ===== 카드 빠른 평가 (카드 상세 헤더 아래: 점수 고르고 등록, 한 줄은 선택) =====
# 등록하면 player_reviews에 후기 한 줄로 저장 (점수만이어도 후기 수·홈 최근 후기에 포함)
# is_quick = 빠른 평가로 쓴 후기 표시. 횟수 제한 없음 (평균은 같은 사람 최신 1개만 셈)
_quick_review_ready = False

def ensure_quick_review_column(cur):
    """빠른 평가 표시 칸 (서버 켜진 뒤 한 번만 확인)"""
    global _quick_review_ready
    if _quick_review_ready:
        return
    cur.execute("ALTER TABLE player_reviews ADD COLUMN IF NOT EXISTS is_quick BOOLEAN DEFAULT false")
    cur.connection.commit()   # 만든 칸이 확실히 남도록 바로 저장
    _quick_review_ready = True


def get_card_rating_summary(cur, spid):
    """평균·인원. 별점 있는 후기 기준, 같은 사람(회원/IP)은 최신 1개만 셈 (마음 바꾸면 새 점수로)"""
    ensure_quick_review_column(cur)
    cur.execute("""
        SELECT ROUND(AVG(rating)::numeric, 1) AS avg, COUNT(*) AS cnt FROM (
            SELECT DISTINCT ON (vk) vk, rating FROM (
                SELECT CASE WHEN user_id IS NOT NULL THEN 'u:' || user_id
                            ELSE 'ip:' || COALESCE(ip_hash, 'id' || id) END AS vk,
                       rating, created_at
                FROM player_reviews
                WHERE spid = %s AND is_deleted = false AND parent_comment_id IS NULL AND rating IS NOT NULL
            ) x ORDER BY vk, created_at DESC
        ) t
    """, (spid,))
    row = cur.fetchone()
    return {'avg': float(row['avg']) if row['avg'] is not None else None,
            'count': row['cnt'] or 0}


def json_write_block(kind):
    """JSON API용 비회원 작성 제한 확인 (anon_write_block의 JSON 버전)"""
    if 'user_id' in session:
        return None
    ip = get_client_ip()
    if is_ip_banned(ip):
        return jsonify({'success': False, 'message': '작성이 제한된 사용자입니다.'}), 403
    if is_rate_limited(ip, kind):
        return jsonify({'success': False, 'message': '너무 빠르게 작성하고 있어요. 잠시 후 다시 시도해주세요.'}), 429
    return None


@app.route('/api/card_rating/<int:spid>', methods=['POST'])
def rate_card(spid):
    """빠른 평가 등록: 점수(필수) + 한 줄(선택). 비밀번호 없음, 삭제는 같은 IP·같은 회원만"""
    blocked = json_write_block('review')
    if blocked:
        return blocked
    data = request.get_json(silent=True) or {}
    try:
        rating = int(data.get('rating'))
    except (TypeError, ValueError):
        rating = 0
    if not 1 <= rating <= 10:
        return jsonify({'success': False, 'message': '점수를 먼저 골라 주세요'}), 400
    content = (data.get('content') or '').strip()[:100]
    conn = get_db_connection()
    cur = conn.cursor()
    try:
        ensure_quick_review_column(cur)
        if 'user_id' in session:
            author, user_id, ip_hash, author_ip = session.get('user_name', '회원'), session.get('user_id'), None, None
        else:
            author, user_id = ANON_NAME, None
            ip_hash, author_ip = hash_ip(get_client_ip()), get_client_ip()
        cur.execute("""
            INSERT INTO player_reviews
            (spid, author, content, rating, user_id, password_hash, ip_hash, author_ip, parent_comment_id, is_quick, created_at)
            VALUES (%s, %s, %s, %s, %s, NULL, %s, %s, NULL, true, %s)
        """, (spid, author, content, rating, user_id, ip_hash, author_ip, datetime.now(pytz.UTC)))
        conn.commit()
        return jsonify({'success': True})
    except Exception as e:
        conn.rollback()
        print(f"[오류] {request.path}: {e}")  # 자세한 내용은 서버 로그에만
        return jsonify({'success': False, 'message': '등록 중 오류가 발생했습니다'}), 500
    finally:
        cur.close()
        conn.close()


@app.route('/player_review/<int:review_id>/admin_delete', methods=['POST'])
@admin_required
def admin_delete_player_review(review_id):
    """관리자 전용 선수 후기 삭제 (Soft Delete)"""
    conn = get_db_connection()
    cur = conn.cursor()
    
    try:
        # 후기 존재 확인
        cur.execute("SELECT id, spid FROM player_reviews WHERE id = %s", (review_id,))
        review = cur.fetchone()
        
        if not review:
            return jsonify({'success': False, 'message': '후기를 찾을 수 없습니다'}), 404
        
        # Soft Delete: is_deleted를 true로 설정
        cur.execute("""
            UPDATE player_reviews 
            SET is_deleted = true, 
                deleted_at = CURRENT_TIMESTAMP,
                deleted_by = %s
            WHERE id = %s
        """, (session.get('user_id'), review_id))
        
        conn.commit()
        return jsonify({
            'success': True, 
            'message': '후기가 삭제되었습니다',
            'spid': review['spid']
        })
        
    except Exception as e:
        conn.rollback()
        print(f"[오류] {request.path}: {e}")  # 자세한 내용은 서버 로그에만
        return jsonify({'success': False, 'message': '삭제 중 오류가 발생했습니다'}), 500
    finally:
        cur.close()
        conn.close()


@app.route('/player_review/<int:review_id>/delete', methods=['POST'])
def delete_player_review(review_id):
    """선수 후기 삭제 (Soft Delete)"""
    conn = get_db_connection()
    cur = conn.cursor()
    
    try:
        # 후기 조회
        cur.execute("SELECT password_hash, spid, user_id, ip_hash FROM player_reviews WHERE id = %s", (review_id,))
        review = cur.fetchone()
        
        if not review:
            cur.close()
            conn.close()
            return jsonify({'success': False, 'message': '후기를 찾을 수 없습니다'}), 404
        
        # 권한 확인
        deleted_by = None
        if review['user_id']:
            # 로그인 유저가 작성한 후기: 세션 user_id 확인
            if 'user_id' not in session or session['user_id'] != review['user_id']:
                cur.close()
                conn.close()
                return jsonify({'success': False, 'message': '본인이 작성한 후기만 삭제할 수 있습니다'}), 403
            deleted_by = session.get('user_id')
        elif not review['password_hash']:
            # 빠른 평점 한 줄 후기(비밀번호 없음): 쓴 IP와 같아야 삭제
            if not review['ip_hash'] or review['ip_hash'] != hash_ip(get_client_ip()):
                cur.close()
                conn.close()
                return jsonify({'success': False, 'message': '작성한 기기(같은 인터넷)에서만 삭제할 수 있습니다'}), 403
        else:
            # 비로그인 유저가 작성한 후기: 비밀번호 확인
            password = request.form.get('password', '')
            if not verify_password(password, review['password_hash']):
                cur.close()
                conn.close()
                return jsonify({'success': False, 'message': '비밀번호가 일치하지 않습니다'}), 403
        
        # Soft Delete: is_deleted를 true로 설정
        cur.execute("""
            UPDATE player_reviews 
            SET is_deleted = true, 
                deleted_at = CURRENT_TIMESTAMP,
                deleted_by = %s
            WHERE id = %s
        """, (deleted_by, review_id))
        
        conn.commit()
        return jsonify({'success': True, 'message': '후기가 삭제되었습니다', 'spid': review['spid']})
        
    except Exception as e:
        conn.rollback()
        print(f"[오류] {request.path}: {e}")  # 자세한 내용은 서버 로그에만
        return jsonify({'success': False, 'message': '삭제 중 오류가 발생했습니다'}), 500
    finally:
        cur.close()
        conn.close()


@app.route('/player_review/vote/<int:review_id>/<vote_type>', methods=['POST'])
def vote_player_review(review_id, vote_type):
    """선수 후기 추천/비추천"""
    if vote_type not in ['like', 'dislike']:
        return jsonify({'success': False, 'message': '잘못된 요청입니다'}), 400
    
    # IP 해시 생성
    ip = get_client_ip()
    ip_hash = hash_ip(ip)
    
    conn = get_db_connection()
    cur = conn.cursor()
    
    try:
        # 이미 투표했는지 확인
        cur.execute("""
            SELECT vote_type FROM player_review_votes 
            WHERE review_id = %s AND ip_hash = %s
        """, (review_id, ip_hash))
        
        existing_vote = cur.fetchone()
        
        if existing_vote:
            return jsonify({
                'success': False, 
                'message': '이미 투표하셨습니다'
            }), 400
        
        # 투표 기록 저장
        cur.execute("""
            INSERT INTO player_review_votes (review_id, ip_hash, vote_type)
            VALUES (%s, %s, %s)
        """, (review_id, ip_hash, vote_type))
        
        # 후기의 추천/비추천 수 업데이트
        if vote_type == 'like':
            cur.execute("""
                UPDATE player_reviews 
                SET likes = likes + 1 
                WHERE id = %s
            """, (review_id,))
        else:
            cur.execute("""
                UPDATE player_reviews 
                SET dislikes = dislikes + 1 
                WHERE id = %s
            """, (review_id,))
        
        conn.commit()
        
        # 업데이트된 정보 가져오기
        cur.execute("""
            SELECT likes, dislikes, (likes - dislikes) as net_votes 
            FROM player_reviews 
            WHERE id = %s
        """, (review_id,))
        
        result = cur.fetchone()
        
        return jsonify({
            'success': True,
            'likes': result['likes'],
            'dislikes': result['dislikes'],
            'net_votes': result['net_votes']
        })
        
    except Exception as e:
        conn.rollback()
        print(f"[오류] {request.path}: {e}")  # 자세한 내용은 서버 로그에만
        return jsonify({'success': False, 'message': '오류가 발생했습니다'}), 500
    
    finally:
        cur.close()
        conn.close()


@app.route('/login')
def login():
    """Google OAuth 로그인 시작"""
    redirect_uri = url_for('auth_callback', _external=True)
    return google.authorize_redirect(redirect_uri)


@app.route('/auth/callback')
def auth_callback():
    """Google OAuth 콜백"""
    try:
        # Google로부터 토큰 받기
        token = google.authorize_access_token()
        
        # 사용자 정보 가져오기
        user_info = token.get('userinfo')
        
        if not user_info:
            return "사용자 정보를 가져올 수 없습니다.", 400
        
        # DB에서 사용자 확인 또는 생성
        conn = get_db_connection()
        cur = conn.cursor()
        
        # 기존 사용자 확인
        cur.execute("""
            SELECT id, name, email, role, profile_image
            FROM public.users
            WHERE oauth_provider = 'google' AND oauth_id = %s
        """, (user_info['sub'],))
        
        user = cur.fetchone()
        
        if user:
            # 기존 사용자 - 마지막 로그인 시간 업데이트
            cur.execute("""
                UPDATE public.users
                SET last_login = CURRENT_TIMESTAMP
                WHERE id = %s
            """, (user['id'],))
        else:
            # 신규 사용자 - 생성
            cur.execute("""
                INSERT INTO public.users (email, name, profile_image, oauth_provider, oauth_id)
                VALUES (%s, %s, %s, 'google', %s)
                RETURNING id, name, email, role, profile_image
            """, (
                user_info.get('email'),
                user_info.get('name'),
                user_info.get('picture'),
                user_info['sub']
            ))
            user = cur.fetchone()
        
        conn.commit()
        cur.close()
        conn.close()
        
        # 세션에 사용자 정보 저장
        session.permanent = True
        session['user_id'] = user['id']
        session['user_name'] = user['name']
        session['user_email'] = user['email']
        session['user_role'] = user['role']
        session['user_profile_image'] = user['profile_image']
        
        # 메인 페이지로 리다이렉트
        return redirect('/')
        
    except Exception as e:
        print(f"OAuth 에러: {e}")
        return "로그인 중 오류가 발생했습니다", 500


@app.route('/logout')
def logout():
    """로그아웃"""
    session.clear()
    return redirect('/')


@app.route('/auth/status')
def auth_status():
    """로그인 상태 확인 (API)"""
    if 'user_id' in session:
        return jsonify({
            'logged_in': True,
            'user': {
                'name': session.get('user_name'),
                'email': session.get('user_email'),
                'role': session.get('user_role'),
                'profile_image': session.get('user_profile_image')
            }
        })
    else:
        return jsonify({'logged_in': False})
    

# 선수 이름 자동완성용 목록 (시즌 많은 순), 10분간 메모리에 저장
_player_names_cache = {'names': [], 'time': None}


def get_all_player_names():
    """전체 선수 이름을 (원래 이름, 소문자 이름) 목록으로 반환. DB는 10분에 1번만 조회"""
    now = datetime.now()
    c = _player_names_cache
    if c['names'] and c['time'] and (now - c['time']).total_seconds() < 600:
        return c['names']
    conn = get_db_connection()
    try:
        cur = conn.cursor()
        cur.execute("""
            SELECT player_name, COUNT(*) AS card_count
            FROM player_cards
            WHERE player_name IS NOT NULL
            GROUP BY player_name
            ORDER BY card_count DESC, player_name
        """)
        names = [(row['player_name'], row['player_name'].lower()) for row in cur.fetchall()]
        cur.close()
    finally:
        conn.close()
    c['names'] = names
    c['time'] = now
    return names


@app.route('/api/player_names')
def get_player_names():
    """선수 이름 자동완성: 검색어가 들어간 이름 상위 10개 (시즌 많은 순)"""
    term = request.args.get('q', '').strip().lower()
    if len(term) < 2:
        return jsonify([])
    result = []
    for name, lower in get_all_player_names():
        if term in lower:
            result.append({'name': name})
            if len(result) >= 10:
                break
    return jsonify(result)


@app.route('/tierlist')
def tierlist():
    """팀컬러 티어리스트 페이지"""
    conn = get_db_connection()
    cur = conn.cursor()
    
    # 사용 가능한 날짜 목록 가져오기 (최신순)
    cur.execute("""
        SELECT crawl_date 
        FROM team_rankings 
        ORDER BY crawl_date DESC
    """)
    available_dates = [row['crawl_date'].strftime('%Y-%m-%d') for row in cur.fetchall()]
    
    # 팀 로고 데이터 가져오기
    cur.execute("""
        SELECT team_name, logo_url 
        FROM team_logos 
        ORDER BY team_name
    """)
    team_logos = {row['team_name']: row['logo_url'] for row in cur.fetchall()}
    
    # 포메이션 로고 데이터 가져오기
    cur.execute("""
        SELECT formation_name, logo_url 
        FROM formation_logos 
        ORDER BY formation_name
    """)
    formation_logos = {row['formation_name']: row['logo_url'] for row in cur.fetchall()}
    
    cur.execute("""
        SELECT season_id, season_img_url 
        FROM seasons
    """)
    season_logos = {str(row['season_id']): row['season_img_url'] for row in cur.fetchall()}
    
    cur.close()
    conn.close()
    
    tc_param = request.args.get('tc', '')
    tab_param = request.args.get('tab', '')

        # 카톡 공유 문구: 공유한 탭/팀컬러에 따라 다르게
    if tab_param == 'card' and tc_param:
        og_title = f"FCOnQ : {tc_param} 선수 티어리스트"
        og_description = "포지션별 랭커 사용률 순위"
    elif tab_param == 'card' and request.args.get('view') == 'pos':
        og_title = "FCOnQ : 포지션별 선수 티어리스트"
        og_description = "포지션별 랭커 사용률 순위"
    elif tab_param == 'card':
        og_title = "FCOnQ : 선수 티어리스트"
        og_description = "팀컬러별 랭커 사용 선수 순위"
    elif tab_param == 'teamcolor':
        og_title = "FCOnQ : 팀컬러 티어리스트"
        og_description = "랭커 팀컬러 사용률 순위"
    elif tab_param == 'keyboard':
        og_title = "FCOnQ : 키보드 티어리스트"
        og_description = "키보드 · 패드 랭커 비율 · 팀컬러 · 포메이션"
    elif tab_param == 'trait':
        og_title = "FCOnQ : 신규 특성 티어리스트"
        og_description = "포지션별 신규 특성 사용률 순위"
    elif tab_param == 'price':
        og_title = "FCOnQ : 시세 티어리스트"
        og_description = "급등 · 급락 카드 순위"
    else:
        og_title = "FCOnQ : FC온라인 티어리스트"
        og_description = "팀컬러 · 선수 · 신규 특성 · 시세 순위"
    
    return render_template('tierlist.html', 
                         available_dates=available_dates,
                         team_logos=team_logos,
                         formation_logos=formation_logos,
                         season_logos=season_logos,
                         og_title=og_title,
                         og_description=og_description)


@app.route('/utility')
def utility():
    """유틸리티 모음 페이지 (미페 검색기, 수수료 계산기 등)"""
    return render_template('utility.html')

@app.route('/fee_calculator')
def fee_calculator():
    """수수료 계산기 페이지"""
    return render_template('fee_calculator.html')


_club_value_cache = {'time': 0, 'data': None}


def club_value_distribution():
    """랭커 구단가치 분포 (최신 크롤링 기준, 1억 미만 제외, 30분 캐시). 실패하면 이전 값, 없으면 None"""
    if time.time() - _club_value_cache['time'] < 1800:
        return _club_value_cache['data']
    _club_value_cache['time'] = time.time()
    conn = None
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("""
            WITH last AS (
                SELECT crawl_date, squad_full_data FROM card_tierlist_rankings
                WHERE squad_full_data IS NOT NULL
                ORDER BY crawl_date DESC, id DESC LIMIT 1
            ), v AS MATERIALIZED (
                SELECT crawl_date, (jsonb_path_query(squad_full_data, '$.*[*].squad_value') #>> '{}')::float8 / 1e8 AS x
                FROM last
            )
            SELECT MAX(crawl_date) AS crawl_date, COUNT(*) AS n, AVG(x) AS mean,
                   percentile_cont(ARRAY(SELECT g / 200.0::float8 FROM generate_series(0, 200) g))
                       WITHIN GROUP (ORDER BY x) AS q,
                   COUNT(*) FILTER (WHERE x >= 1000) AS over_n,
                   (SELECT array_agg(h.n ORDER BY h.b) FROM (
                        SELECT b, COUNT(v2.x) AS n FROM generate_series(0, 49) b
                        LEFT JOIN v v2 ON v2.x >= 1 AND v2.x >= b * 20 AND v2.x < (b + 1) * 20
                        GROUP BY b) h) AS hist
            FROM v WHERE x >= 1
        """)
        r = cur.fetchone()
        if r and r['n']:
            data = {
                'date': f"{r['crawl_date'].month}월 {r['crawl_date'].day}일",
                'count': r['n'],
                'mean': round(r['mean'], 1),
                'median': round(r['q'][100], 1),
                'q': [round(x, 2) for x in r['q']],
                'hist': r['hist'],
                'over_pct': round(r['over_n'] * 100 / r['n'], 1),
                'prev': None,
            }
            _club_value_cache['data'] = data
            # 한 달 전 중간값·평균 (30일 전 기록, 그날 크롤링이 없으면 최대 5일 더 이전까지)
            cur.execute("""
                WITH old AS (
                    SELECT squad_full_data FROM card_tierlist_rankings
                    WHERE squad_full_data IS NOT NULL AND crawl_date BETWEEN %s AND %s
                    ORDER BY crawl_date DESC, id DESC LIMIT 1
                ), v AS (
                    SELECT (jsonb_path_query(squad_full_data, '$.*[*].squad_value') #>> '{}')::float8 / 1e8 AS x
                    FROM old
                )
                SELECT AVG(x) AS mean, percentile_cont(0.5) WITHIN GROUP (ORDER BY x) AS median
                FROM v WHERE x >= 1
            """, (r['crawl_date'] - timedelta(days=35), r['crawl_date'] - timedelta(days=30)))
            p = cur.fetchone()
            if p and p['median']:
                data['prev'] = {'mean': round(p['mean'], 1), 'median': round(p['median'], 1)}
        cur.close()
    except Exception as e:
        print(f"구단가치 분포 계산 실패: {e}")
        _club_value_cache['time'] = time.time() - 1740   # 1분 뒤 다시 시도
    finally:
        if conn:
            conn.close()
    return _club_value_cache['data']


@app.route('/club_value')
def club_value_page():
    """내 구단가치 순위 (랭커 구단가치 분포)"""
    return render_template('club_value.html', dist=club_value_distribution())

@app.route('/user_search')
def user_search_page():
    """유저(구단주) 검색 페이지"""
    return render_template('user_search.html')

@app.route('/miniface_search')
def miniface_search():
    """미니 페이스온 검색기 페이지"""
    return render_template('miniface_search.html')

def get_nation_club_stages(cur, tc_name):
    cur.execute("SELECT stat1_name, stat2_name, image_url FROM teamcolor_effects WHERE name = %s", (tc_name,))
    row = cur.fetchone()

    if not row or (not row['stat1_name'] and not row['stat2_name']):
        return {'image_url': row['image_url'] if row else None, 'stages': None}

    s1, s2 = row['stat1_name'], row['stat2_name']
    stages = [
        {'stage': 1, 'min_count': 3, 'items': ['전체능력치 +1']},
        {'stage': 2, 'min_count': 6, 'items': ['전체능력치 +3']},
        {'stage': 3, 'min_count': 8, 'items': ['전체능력치 +3', f'{s1} +2', f'{s2} +1']},
        {'stage': 4, 'min_count': 11, 'items': ['전체능력치 +4', f'{s1} +3', f'{s2} +3']},
    ]
    return {'image_url': row['image_url'], 'stages': stages}


def get_trait_teamcolor_detail(cur, tc_name, include_players=True):
    cur.execute("SELECT id FROM special_teamcolors WHERE name = %s", (tc_name,))
    tc_row = cur.fetchone()

    if not tc_row:
        return {'image_url': None, 'min_count': None, 'stats': [], 'players': []}

    teamcolor_id = tc_row['id']

    cur.execute("""
        SELECT min_count, image_url, stat1_name, stat1_value, stat2_name, stat2_value,
               stat3_name, stat3_value, stat4_name, stat4_value
        FROM teamcolor_effects WHERE name = %s AND type = '특성'
    """, (tc_name,))
    eff_row = cur.fetchone()

    stats = []
    min_count = None
    image_url = None
    if eff_row:
        min_count = eff_row['min_count']
        image_url = eff_row['image_url']
        for i in range(1, 5):
            sname = eff_row[f'stat{i}_name']
            sval = eff_row[f'stat{i}_value']
            if sname and sval is not None:
                stats.append({'name': sname, 'value': sval})

    # 여러 개를 한 번에 보여 줄 때(키워드·능력치 검색)는 선수 목록을 빼고 보냄
    # → 화면에서 해당 팀컬러를 펼칠 때 /api/teamcolor_search_by_name 으로 따로 불러옴
    if not include_players:
        return {
            'image_url': image_url,
            'min_count': min_count,
            'stats': stats,
            'players': [],
            'players_lazy': True
        }

    cur.execute("""
        SELECT pc.spid, pc.player_name, pc.position,
               pc.full_data->'game_info' AS game_info
        FROM player_cards pc
        WHERE RIGHT(pc.spid::text, 6) IN (
            SELECT player_id FROM special_teamcolor_players WHERE teamcolor_id = %s
        )
        ORDER BY pc.player_name, array_position(%s::integer[], CAST(LEFT(pc.spid::text, 3) AS INTEGER))
    """, (teamcolor_id, SEASON_ORDER))
    cards = cur.fetchall()

    cur.execute("SELECT trait_name FROM player_traits WHERE trait_type = 'new'")
    new_trait_names = set(row['trait_name'] for row in cur.fetchall())

    players = {}
    for c in cards:
        pid = str(c['spid'])[-6:]
        if pid not in players:
            players[pid] = {'pid': pid, 'name': c['player_name'], 'cards': []}
        game_info = c['game_info'] or {}
        traits = game_info.get('traits', [])
        new_trait = next((t for t in traits if t in new_trait_names), None)
        players[pid]['cards'].append({
            'spid': c['spid'],
            'salary': game_info.get('salary', ''),
            'new_trait': new_trait,
            'position': c['position']
        })

    return {
        'image_url': image_url,
        'min_count': min_count,
        'stats': stats,
        'players': list(players.values())
    }

@app.route('/api/teamcolor_search_by_name')
def api_teamcolor_search_by_name():
    tc_type = request.args.get('type')
    tc_name = request.args.get('name', '').strip()

    if not tc_type or not tc_name:
        return jsonify({'success': False, 'message': '팀컬러를 선택해주세요'}), 400

    conn = get_db_connection()
    try:
        cur = conn.cursor()

        if tc_type in ('nation', 'club'):
            result = get_nation_club_stages(cur, tc_name)
            return jsonify({'success': True, 'type': tc_type, 'name': tc_name, **result})

        elif tc_type == 'trait':
            result = get_trait_teamcolor_detail(cur, tc_name)
            return jsonify({'success': True, 'type': 'trait', 'name': tc_name, **result})

        return jsonify({'success': False, 'message': '잘못된 요청입니다'}), 400

    finally:
        conn.close()
        
@app.route('/api/teamcolor_search_by_keyword')
def api_teamcolor_search_by_keyword():
    tc_type = request.args.get('type')
    keyword = request.args.get('keyword', '').strip()

    if not tc_type or not keyword:
        return jsonify({'success': False, 'message': '검색어를 입력해주세요'}), 400

    conn = get_db_connection()
    try:
        cur = conn.cursor()

        if tc_type == 'nation':
            cur.execute("""
                SELECT nation_name AS name FROM nation_teamcolors
                WHERE nation_name ILIKE %s
                ORDER BY nation_name COLLATE "C"
            """, (f'%{keyword}%',))
        elif tc_type == 'club':
            cur.execute("""
                SELECT club_name AS name FROM club_teamcolors
                WHERE club_name ILIKE %s
                ORDER BY club_name COLLATE "C"
            """, (f'%{keyword}%',))
        elif tc_type == 'trait':
            cur.execute("""
                SELECT name FROM special_teamcolors
                WHERE name ILIKE %s
                ORDER BY name COLLATE "C"
            """, (f'%{keyword}%',))
        else:
            return jsonify({'success': False, 'message': '잘못된 요청입니다'}), 400

        matched = cur.fetchall()

        results = []
        for row in matched:
            name = row['name']
            if tc_type == 'trait':
                detail = get_trait_teamcolor_detail(cur, name, include_players=False)
                results.append({'type': 'trait', 'name': name, **detail})
            else:
                detail = get_nation_club_stages(cur, name)
                results.append({'type': tc_type, 'name': name, **detail})

        return jsonify({'success': True, 'keyword': keyword, 'results': results})

    finally:
        conn.close()        
        
@app.route('/api/teamcolor_search_by_stat')
def api_teamcolor_search_by_stat():
    stat_list = [s.strip() for s in request.args.getlist('stat') if s.strip()]
    stat_list = list(dict.fromkeys(stat_list))  # 중복 제거, 순서 유지

    if not stat_list:
        return jsonify({'success': False, 'message': '능력치를 선택해주세요'}), 400

    conditions = []
    params = []
    for s in stat_list:
        stripped = s.replace(' ', '')
        conditions.append("""(
            REPLACE(stat1_name, ' ', '') = %s
            OR REPLACE(stat2_name, ' ', '') = %s
            OR REPLACE(stat3_name, ' ', '') = %s
            OR REPLACE(stat4_name, ' ', '') = %s
        )""")
        params.extend([stripped, stripped, stripped, stripped])

    where_clause = " AND ".join(conditions)

    conn = get_db_connection()
    try:
        cur = conn.cursor()

        cur.execute(f"""
            SELECT DISTINCT type, name,
                   CASE WHEN type = '특성' THEN 1 ELSE 0 END AS type_order
            FROM teamcolor_effects
            WHERE {where_clause}
            ORDER BY type_order, name
        """, params)
        matched = cur.fetchall()

        results = []
        for row in matched:
            if row['type'] == '특성':
                detail = get_trait_teamcolor_detail(cur, row['name'], include_players=False)
                results.append({'type': 'trait', 'name': row['name'], **detail})
            else:
                detail = get_nation_club_stages(cur, row['name'])
                results.append({'type': 'nation_or_club', 'name': row['name'], **detail})

        return jsonify({'success': True, 'stats': stat_list, 'results': results})

    finally:
        conn.close()

@app.route('/teamcolor_search')
def teamcolor_search():
    """팀컬러 상세 검색 페이지"""
    conn = get_db_connection()
    try:
        cur = conn.cursor()

        cur.execute('SELECT nation_name FROM nation_teamcolors ORDER BY nation_name COLLATE "C"')
        nation_teamcolors = [row['nation_name'] for row in cur.fetchall()]

        cur.execute('SELECT club_name FROM club_teamcolors ORDER BY club_name COLLATE "C"')
        club_teamcolors = [row['club_name'] for row in cur.fetchall()]

        cur.execute('SELECT name FROM special_teamcolors ORDER BY name COLLATE "C"')
        trait_teamcolors = [row['name'] for row in cur.fetchall()]

        stat_names = STAT_NAMES

        cur.execute("SELECT season_id, season_img_url FROM seasons")
        season_logos = {str(row['season_id']): row['season_img_url'] for row in cur.fetchall()}

        cur.close()
    finally:
        conn.close()

    return render_template('teamcolor_search.html',
                            nation_teamcolors=nation_teamcolors,
                            club_teamcolors=club_teamcolors,
                            trait_teamcolors=trait_teamcolors,
                            stat_names=stat_names,
                            season_logos=season_logos)

@app.route('/api/card_hover/<int:spid>')
@app.route('/api/card_hover/<int:spid>')
def card_hover(spid):
    conn = get_db_connection()
    try:
        cur = conn.cursor()
        cur.execute("""
            SELECT 
                pc.full_data->'basic_info' as basic_info,
                pc.full_data->'game_info' as game_info,
                pc.full_data->'image_info' as image_info
            FROM player_cards pc
            WHERE pc.spid = %s
        """, (spid,))
        card = cur.fetchone()
        cur.close()
    finally:
        conn.close()

    if not card:
        return jsonify({}), 404
    return jsonify({
        'name': card['basic_info']['name'],
        'height': str(card['basic_info'].get('height', '')).replace('cm', '').strip(),
        'weight': str(card['basic_info'].get('weight', '')).replace('kg', '').strip(),
        'body_type': card['basic_info'].get('body_type', ''),
        'salary': card['game_info'].get('salary', ''),
        'traits': card['game_info'].get('traits', []),
        'preferred_foot': card['game_info'].get('preferred_foot', ''),
        'weak_foot': card['game_info'].get('weak_foot', ''),
    })


@app.route('/api/search_miniface', methods=['POST'])
def search_miniface():
    """미페 검색 API"""
    try:
        data = request.get_json()
        player_name = data.get('player_name', '').strip()
        
        if not player_name:
            return jsonify({'success': False, 'message': '선수 이름을 입력해주세요'}), 400
        
        conn = get_db_connection()
        cur = conn.cursor()
        
        # 선수 검색 (시즌 정보와 JOIN)
        query = """
            WITH player_counts AS (
                SELECT 
                    player_name,
                    COUNT(*) as card_count
                FROM public.player_cards
                WHERE player_name ILIKE %s
                GROUP BY player_name
            )
            SELECT 
                pc.spid,
                pc.player_name,
                pc.season_name,
                pc.full_data->'image_info'->>'mini_faceon' as image,
                s.season_img_url,
                CAST(LEFT(pc.spid::text, 3) AS INTEGER) as season_id
            FROM public.player_cards pc
            LEFT JOIN public.seasons s 
                ON CAST(LEFT(pc.spid::text, 3) AS INTEGER) = s.season_id
            INNER JOIN player_counts pco
                ON pc.player_name = pco.player_name
            WHERE pc.player_name ILIKE %s
            ORDER BY 
                pco.card_count DESC, 
                pc.player_name,
                array_position(%s::integer[], CAST(LEFT(pc.spid::text, 3) AS INTEGER))
        """

        cur.execute(query, (f'%{player_name}%', f'%{player_name}%', SEASON_ORDER))        
        results = cur.fetchall()
        
        cur.close()
        conn.close()
        
        if not results:
            return jsonify({'success': False, 'message': '검색 결과가 없습니다'})
        
        # 결과 포맷팅 (딕셔너리 접근)
        cards = []
        for row in results:
            cards.append({
                'spid': row['spid'],
                'player_name': row['player_name'],
                'season_name': row['season_name'],
                'image': row['image'] or '',   # 크롤러가 저장한 최신 미페 (예: _26 이미지)
                'season_img_url': row['season_img_url'] if row['season_img_url'] else ''
            })
        
        return jsonify({'success': True, 'cards': cards})
        
    except Exception as e:
        import traceback
        error_detail = traceback.format_exc()
        print(f"검색 오류 상세: {error_detail}")
        print(f"[오류] {request.path}: {e}")  # 자세한 내용은 서버 로그에만
        return jsonify({'success': False, 'message': '검색 중 오류가 발생했습니다'}), 500


@app.route('/api/get_tierlist_data')
def get_tierlist_data():
    """특정 날짜의 티어리스트 데이터 반환"""
    date = request.args.get('date')
    
    if not date:
        return jsonify({'success': False, 'message': '날짜를 선택해주세요'}), 400
    
    conn = get_db_connection()
    cur = conn.cursor()
    
    cur.execute("""
        SELECT full_data 
        FROM team_rankings 
        WHERE crawl_date = %s
    """, (date,))
    
    result = cur.fetchone()
    
    cur.close()
    conn.close()
    
    if not result:
        return jsonify({'success': False, 'message': '데이터가 없습니다'}), 404
    
    return jsonify({'success': True, 'data': result['full_data']})


@app.route('/api/get_all_tierlist_data')
def get_all_tierlist_data():
    """모든 날짜의 티어리스트 데이터 반환 (최근 15개)"""
    ranking = request.args.get('ranking', '10000')
    
    conn = get_db_connection()
    cur = conn.cursor()
    
    # 최근 10개 날짜 데이터 가져오기
    cur.execute("""
        SELECT crawl_date, full_data 
        FROM team_rankings 
        ORDER BY crawl_date DESC 
        LIMIT 10
    """)
    
    results = []
    for row in cur.fetchall():
        date = row['crawl_date'].strftime('%m-%d')  # MM-DD 형식
        full_data = row['full_data']
        
        # 해당 ranking_range 찾기
        for dataset in full_data:
            if dataset['ranking_range'] == f'1-{ranking}':
                results.append({
                    'date': date,
                    'teams': dataset['teams'][:30]  # 상위 20개만
                })
                break
    
    # 날짜순 정렬 (오래된 것부터)
    results.reverse()
    
    cur.close()
    conn.close()
    
    return jsonify({'success': True, 'data': results})

# 티어리스트 / 스쿼드 메이커 공통: 이 인원 미만 팀컬러는 제외
TIERLIST_MIN_USERS = 10
TIERLIST_EXCLUDE_TEAMCOLORS = {'단일 팀'}

# ===== 티어리스트 계열 API 메모리 캐시 =====
# 랭커 데이터는 크롤러가 하루 한 번만 바꾸는데, 덩어리가 커서(압축 상태로 약 1MB) 매번 꺼내면 2~3초 걸림
# → 10분 동안 계산 결과를 재사용 (크롤링 직후 최대 10분 늦게 반영)
TIERLIST_CACHE_SEC = 600
_tierlist_api_cache = {}   # {키: (저장 시각, 결과)}
_tierlist_cache_lock = threading.Lock()
# 종류별 최대 개수 (서버 메모리 512MB라 크게 잡지 않음, 결과 1개 크기는 로컬 측정값)
TIERLIST_CACHE_LIMITS = {
    'card_tierlist': 9,       # 티어리스트 1개 약 3~5MB (구단가치 구간별)
    'card_positions': 9,      # 카드-포지션별 1개 약 0.3MB (구단가치 구간별)
    'squad_cards': 20,        # 스쿼드 메이커 팀컬러 카드 1개 약 1MB
    'squad_teamcolors': 20,   # 아주 작음
    'ranker_all': 40,         # 랭커 목록 1개 약 0.4MB
    'ranker_detail': 300,     # 랭커 1명 아주 작음
}


def tierlist_cache_get(key):
    hit = _tierlist_api_cache.get(key)
    if hit and time.time() - hit[0] < TIERLIST_CACHE_SEC:
        return hit[1]
    return None


def tierlist_cache_set(key, value):
    now = time.time()
    limit = TIERLIST_CACHE_LIMITS.get(key[0], 20)
    with _tierlist_cache_lock:
        # 10분 지난 결과는 바로 지워서 메모리 반납
        for k in [k for k, (t, _) in _tierlist_api_cache.items() if now - t >= TIERLIST_CACHE_SEC]:
            _tierlist_api_cache.pop(k, None)
        # 같은 종류가 꽉 찼으면 가장 오래된 것부터 지움
        same = sorted(((t, k) for k, (t, _) in _tierlist_api_cache.items() if k[0] == key[0] and k != key),
                      key=lambda x: x[0])
        for _, k in same[:max(0, len(same) - limit + 1)]:
            _tierlist_api_cache.pop(k, None)
        _tierlist_api_cache[key] = (now, value)


@app.route('/api/get_card_tierlist_data')
def get_card_tierlist_data():
    """카드 티어리스트 데이터 반환 (가장 최근 날짜)"""
    include_hover = request.args.get('include_hover') == 'true'
    bucket = request.args.get('bucket', '').strip()   # 구단가치 구간 (없으면 전체)

    cache_key = ('card_tierlist', include_hover, bucket)
    cached = tierlist_cache_get(cache_key)
    if cached is not None:
        return jsonify(cached)

    conn = get_db_connection()
    try:
        cur = conn.cursor()
        data, status = build_card_tierlist_data(cur, include_hover, bucket)
        cur.close()
    finally:
        conn.close()
    if status == 200:
        tierlist_cache_set(cache_key, data)
    return jsonify(data), status


def build_card_tierlist_data(cur, include_hover, bucket):
    """get_card_tierlist_data 본체: (결과, 상태코드) 반환. 연결 열고 닫기는 호출하는 쪽에서"""
    cur.execute("""
        SELECT full_data, crawl_date
        FROM card_tierlist_rankings 
        ORDER BY crawl_date DESC, id DESC 
        LIMIT 1
    """)

    result = cur.fetchone()

    if not result:
        return {'success': False, 'message': '데이터가 없습니다'}, 404

    full_data = result['full_data']
    bucket_label = ''
    if bucket:
        cur.execute("SELECT label, full_data FROM card_tierlist_gd WHERE bucket = %s", (bucket,))
        gd = cur.fetchone()
        if gd:
            full_data = gd['full_data']
            bucket_label = gd['label']
        else:
            bucket = ''   # 없는 구간이면 전체로

    # ===== 티어리스트 노출 설정 =====
    MIN_USERS = TIERLIST_MIN_USERS # 이 인원 미만 팀컬러는 제외
    EXCLUDE_TEAMCOLORS = TIERLIST_EXCLUDE_TEAMCOLORS
    CARDS_PER_POSITION = 20        # 포지션별로 보낼 최대 카드 수

    usage = full_data.get('_usage') or {}
    order = full_data.get('_order') or [k for k in full_data.keys() if not k.startswith('_')]
    order = [tc for tc in order if tc not in EXCLUDE_TEAMCOLORS]
    if usage:
        order = [tc for tc in order if usage.get(tc, 0) >= MIN_USERS]

    trimmed = {
        '_order': order,
        '_usage': {tc: usage[tc] for tc in order if tc in usage},
        '_logos': {tc: url for tc, url in (full_data.get('_logos') or {}).items() if tc in order},
    }
    for tc in order:
        trimmed[tc] = {pos: cards[:CARDS_PER_POSITION] for pos, cards in (full_data.get(tc) or {}).items()}

    full_data = trimmed
    teamcolor_names = order
    
        # 7일 전 순위 (같은 기준으로 걸러서 비교, 그날 데이터가 없으면 그 이전 중 가장 가까운 날)
    cur.execute("""
        SELECT crawl_date, x->'_order' AS tc_order, x->'_usage' AS tc_usage
        FROM (
            -- full_data를 한 번만 풀어서 필요한 키만 꺼냄 (홈 요약과 같은 방식)
            SELECT crawl_date,
                   (SELECT jsonb_object_agg(key, value) FROM jsonb_each(full_data)
                    WHERE key IN ('_order', '_usage')) AS x
            FROM card_tierlist_rankings
            WHERE crawl_date <= %s
            ORDER BY crawl_date DESC, id DESC
            LIMIT 1
        ) t
    """, (result['crawl_date'] - timedelta(days=7),))
    prev = cur.fetchone()
    rank_change, prev_date = {}, ''
    if prev and not bucket:
        p_usage = prev['tc_usage'] or {}
        p_order = [tc for tc in (prev['tc_order'] or []) if tc not in EXCLUDE_TEAMCOLORS]
        if p_usage:
            p_order = [tc for tc in p_order if p_usage.get(tc, 0) >= MIN_USERS]
        p_rank = {tc: i for i, tc in enumerate(p_order, 1)}
        for i, tc in enumerate(order, 1):
            rank_change[tc] = (p_rank[tc] - i) if tc in p_rank else 'new'
        prev_date = str(prev['crawl_date'])

    cur.execute("""
        SELECT name, min_count, stat1_name, stat1_value, stat2_name, stat2_value,
               stat3_name, stat3_value, stat4_name, stat4_value
        FROM teamcolor_effects
        WHERE type = '소속' AND name = ANY(%s)
    """, (teamcolor_names,))

    effects = {}
    for row in cur.fetchall():
        stats = []
        for i in range(1, 5):
            stat_name = row[f'stat{i}_name']
            stat_value = row[f'stat{i}_value']
            if stat_name and stat_value is not None:
                stats.append({'name': stat_name, 'value': stat_value})
        effects[row['name']] = {
            'min_count': row['min_count'],
            'stats': stats
        }

    hover_map = {}
    price_map = {}
    if include_hover:
        # 화면에 나온 모든 카드의 (spid, 강화단계) 조합 수집
        pair_set = set()
        for tc in teamcolor_names:
            positions = full_data.get(tc, {})
            for pos_cards in positions.values():
                for card in pos_cards:
                    pair_set.add((int(card['spid']), card['buildup']))
        hover_map, price_map = card_hover_price_maps(cur, pair_set)

    response = {'success': True, 'data': full_data, 'effects': effects,
                'crawl_date': str(result['crawl_date']),
                'prev_date': prev_date, 'rank_change': rank_change,
                'bucket': bucket, 'bucket_label': bucket_label}
    if include_hover:
        response['hover_map'] = hover_map
        response['price_map'] = price_map
    return response, 200


def card_hover_price_maps(cur, pair_set):
    """(spid, 강화단계) 조합 → 카드 급여·신규특성(hover_map), 최신 가격(price_map)"""
    hover_map = {}
    price_map = {}
    spid_set = set(p[0] for p in pair_set)
    if spid_set:
        spid_list = list(spid_set)

        cur.execute("SELECT trait_name FROM player_traits WHERE trait_type = 'new'")
        new_trait_names = set(row['trait_name'] for row in cur.fetchall())

        cur.execute("""
            SELECT spid, full_data->'game_info' as game_info
            FROM player_cards
            WHERE spid = ANY(%s)
        """, (spid_list,))

        for row in cur.fetchall():
            game_info = row['game_info'] or {}
            traits = game_info.get('traits', [])
            new_trait = next((t for t in traits if t in new_trait_names), None)
            hover_map[row['spid']] = {
                'salary': game_info.get('salary', ''),
                'new_trait': new_trait
            }

        # (spid, 강화단계) 조합별로 필요한 최신 가격 값 하나만 DB에서 콕 집어서 조회
        pair_list = list(pair_set)
        price_rows = execute_values(cur, """
            SELECT v.spid, v.buildup,
                   cph.full_data #> ARRAY[v.buildup::text, 'values'] -> -1 AS latest_price
            FROM (VALUES %s) AS v(spid, buildup)
            JOIN card_price_history cph ON cph.spid = v.spid
        """, pair_list, template="(%s, %s)", fetch=True)

        for row in price_rows:
            if row['latest_price'] is not None:
                price_map[f"{row['spid']}_{row['buildup']}"] = row['latest_price']

        # 위에서 못 찾은 조합만 card_prices(스냅샷)로 대체
        missing_pairs = [p for p in pair_list if f"{p[0]}_{p[1]}" not in price_map]
        if missing_pairs:
            missing_spids = list(set(p[0] for p in missing_pairs))
            cur.execute("""
                SELECT spid, bp1, bp2, bp3, bp4, bp5, bp6, bp7, bp8, bp9, bp10, bp11, bp12, bp13
                FROM card_prices
                WHERE spid = ANY(%s)
            """, (missing_spids,))
            price_fallback_map = {row['spid']: row for row in cur.fetchall()}

            for spid, buildup in missing_pairs:
                fb = price_fallback_map.get(spid)
                if fb:
                    price = fb.get(f'bp{buildup}')
                    if price is not None:
                        price_map[f"{spid}_{buildup}"] = price
    return hover_map, price_map


POSITION_TIERLIST_LIMIT = 50   # 카드-포지션별: 포지션마다 보여줄 카드 수

@app.route('/api/card_position_tierlist')
def card_position_tierlist():
    """카드 티어리스트 - 포지션별: 팀컬러 상관없이 랭커 전체의 포지션별 카드 사용률 (강화는 합쳐서 집계)"""
    bucket = request.args.get('bucket', '').strip()   # 구단가치 구간 (없으면 전체)
    cache_key = ('card_positions', bucket)
    cached = tierlist_cache_get(cache_key)
    if cached is not None:
        return jsonify(cached)

    conn = get_db_connection()
    try:
        cur = conn.cursor()
        data, status = build_card_position_tierlist(cur, bucket)
        cur.close()
    finally:
        conn.close()
    if status == 200:
        tierlist_cache_set(cache_key, data)
    return jsonify(data), status


def build_card_position_tierlist(cur, bucket):
    """팀컬러별 집계(full_data)를 포지션 기준으로 다시 합산: (결과, 상태코드)"""
    cur.execute("""
        SELECT full_data, crawl_date
        FROM card_tierlist_rankings
        ORDER BY crawl_date DESC, id DESC
        LIMIT 1
    """)
    result = cur.fetchone()
    if not result:
        return {'success': False, 'message': '데이터가 없습니다'}, 404

    full_data = result['full_data']
    if bucket:
        cur.execute("SELECT full_data FROM card_tierlist_gd WHERE bucket = %s", (bucket,))
        gd = cur.fetchone()
        if gd:
            full_data = gd['full_data']
        else:
            bucket = ''   # 없는 구간이면 전체로

    # 분모: 집계된 랭커 수 (팀컬러가 있는 랭커 전원)
    rankers = sum((full_data.get('_usage') or {}).values())
    if not rankers:
        return {'success': False, 'message': '데이터가 없습니다'}, 404

    # 포지션 → spid → {이름, 총 횟수, 강화별 횟수}
    merged = {}
    for tc, positions in full_data.items():
        if tc.startswith('_') or not isinstance(positions, dict):
            continue
        for pos, cards in positions.items():
            box = merged.setdefault(pos, {})
            for c in cards:
                spid = str(c.get('spid'))
                item = box.setdefault(spid, {'name': c.get('name', ''), 'count': 0, 'bu': {}})
                n = int(c.get('count') or 0)
                b = int(c.get('buildup') or 1)
                item['count'] += n
                item['bu'][b] = item['bu'].get(b, 0) + n

    out = {}
    pair_set = set()
    for pos, box in merged.items():
        top = sorted(box.items(), key=lambda x: x[1]['count'], reverse=True)[:POSITION_TIERLIST_LIMIT]
        rows = []
        for spid, item in top:
            bu_sorted = sorted(item['bu'].items(), key=lambda x: x[1], reverse=True)
            main_bu = bu_sorted[0][0]
            rows.append({
                'spid': spid,
                'name': item['name'],
                'count': item['count'],
                'pct': round(item['count'] * 100 / rankers, 1),
                'buildup': main_bu,
                # 강화 분포: 이 카드를 쓴 횟수 중 강화별 비율 (많은 순)
                'bu_dist': [[b, round(n * 100 / item['count'])] for b, n in bu_sorted],
            })
            for b, _ in bu_sorted[:3]:   # 화면에 보이는 상위 3개 강화 가격
                pair_set.add((int(spid), b))
        out[pos] = rows

    hover_map, price_map = card_hover_price_maps(cur, pair_set)
    return {'success': True, 'positions': out, 'rankers': rankers,
            'crawl_date': str(result['crawl_date']), 'bucket': bucket,
            'hover_map': hover_map, 'price_map': price_map}, 200

@app.route('/api/get_price_movers')
def get_price_movers():
    """시세 티어리스트: 기간별 급등/급락 탑30 (price_movers.py가 계산한 결과)"""
    conn = get_db_connection()
    cur = conn.cursor()

    cur.execute("SELECT trait_name FROM player_traits WHERE trait_type = 'new'")
    new_trait_names = set(row['trait_name'] for row in cur.fetchall())

    cur.execute("""
        SELECT pm.period, pm.direction, pm.rank, pm.spid, pm.grade,
               pm.prev_price, pm.cur_price, pm.change_rate, pm.updated_at,
               pc.player_name, pc.full_data->'game_info' AS game_info
        FROM price_movers pm
        LEFT JOIN player_cards pc ON pc.spid = pm.spid
        ORDER BY pm.period, pm.direction, pm.rank
    """)
    rows = cur.fetchall()
    cur.close()
    conn.close()

    if not rows:
        return jsonify({'success': False, 'message': '데이터가 없습니다'}), 404

    result = {}
    for row in rows:
        game_info = row['game_info'] or {}
        traits = game_info.get('traits', [])
        period_data = result.setdefault(str(row['period']), {'up': [], 'down': []})
        period_data[row['direction']].append({
            'rank': row['rank'],
            'spid': row['spid'],
            'grade': row['grade'],
            'prev_price': row['prev_price'],
            'cur_price': row['cur_price'],
            'change_rate': row['change_rate'],
            'name': row['player_name'] or '',
            'salary': game_info.get('salary', ''),
            'new_trait': next((t for t in traits if t in new_trait_names), None)
        })

    return jsonify({
        'success': True,
        'data': result,
        'updated_at': f"{rows[0]['updated_at'].month}월 {rows[0]['updated_at'].day}일"
    })
    
@app.route('/api/get_new_trait_stats')
def get_new_trait_stats():
    """신규 특성 티어리스트: 포지션별 카드 고유(ranker) / 8강 선택(nexon) TOP 5"""
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("""
        SELECT source, position, rank, trait_name, count, ratio, data_date, diff, prev_date
        FROM new_trait_stats
        ORDER BY source, position, rank
    """)
    rows = cur.fetchall()
    cur.close()
    conn.close()

    if not rows:
        return jsonify({'success': False, 'message': '데이터가 없습니다'}), 404

    def to_korean_date(text):
        try:
            d = datetime.strptime(text[:10], '%Y-%m-%d')
            return f"{d.month}월 {d.day}일"
        except Exception:
            return ''

    result = {'ranker': {}, 'nexon': {}}
    dates, prev_dates = {}, {}
    for row in rows:
        result[row['source']].setdefault(row['position'], []).append({
            'rank': row['rank'],
            'name': row['trait_name'],
            'count': row['count'],
            'ratio': row['ratio'],
            'diff': row['diff'],
            'is_new': row['diff'] is None and bool(row['prev_date'])
        })
        dates[row['source']] = to_korean_date(row['data_date'] or '')
        if row['prev_date']:
            prev_dates[row['source']] = to_korean_date(row['prev_date'])

    return jsonify({
        'success': True,
        'data': result,
        'ranker_date': dates.get('ranker', ''),
        'nexon_date': dates.get('nexon', ''),
        'ranker_prev_date': prev_dates.get('ranker', ''),
        'nexon_prev_date': prev_dates.get('nexon', '')
    })    

# ===== 키보드 티어리스트: 키보드 vs 패드 랭커 통계 (keyboard_stats.py가 매일 계산) =====
@app.route('/api/get_keyboard_stats')
def get_keyboard_stats():
    conn = get_db_connection()
    cur = conn.cursor()
    try:
        cur.execute("""
            SELECT crawl_date, data FROM card_tierlist_keyboard
            ORDER BY crawl_date DESC LIMIT 1
        """)
        row = cur.fetchone()
        # 일주일 전 데이터 (변동 표시용). 그날이 비었으면 그 앞 3일 안에서 가장 가까운 날
        prev_row = None
        if row:
            cur.execute("""
                SELECT crawl_date, data FROM card_tierlist_keyboard
                WHERE crawl_date <= %s - 7 AND crawl_date >= %s - 10
                ORDER BY crawl_date DESC LIMIT 1
            """, (row['crawl_date'], row['crawl_date']))
            prev_row = cur.fetchone()
        cur.execute("SELECT team_name, logo_url FROM team_logos")
        table_logos = {r['team_name']: r['logo_url'] for r in cur.fetchall()}
    except Exception:
        conn.rollback()
        row = None
        prev_row = None
    finally:
        cur.close()
        conn.close()

    if not row:
        return jsonify({'success': False, 'message': '데이터가 없습니다'}), 404

    data = row['data']
    if isinstance(data, str):
        data = json.loads(data)

    # 팀컬러: 티어리스트와 같이 '단일 팀' 등은 빼고 TOP 5, 로고는 로고 테이블 우선
    for dev in (data.get('devices') or {}).values():
        tcs = [t for t in dev.get('teamcolors', []) if t.get('name') not in TIERLIST_EXCLUDE_TEAMCOLORS]
        for t in tcs:
            t['logo'] = table_logos.get(t['name']) or t.get('logo')
        dev['teamcolors'] = tcs[:10]
    for r in data.get('top_keyboard', []):
        r['logo'] = table_logos.get(r.get('teamcolor')) or r.get('logo')

    # 일주일 전 요약: 전체 인원 · 평균 구단가치 · 팀컬러 순위 (구간별·키보드 랭커는 출렁임이 커서 비교 안 함)
    prev = None
    if prev_row:
        pdata = prev_row['data']
        if isinstance(pdata, str):
            pdata = json.loads(pdata)
        pdev = pdata.get('devices') or {}
        pd_ = prev_row['crawl_date']
        prev = {
            'date': f"{pd_.month}월 {pd_.day}일",
            'totals': pdata.get('totals') or {},
            'avg_value': {k: (v or {}).get('avg_value') for k, v in pdev.items()},
            'tc_rank': {
                k: {t['name']: i + 1 for i, t in enumerate(
                    [t for t in (v or {}).get('teamcolors', []) if t.get('name') not in TIERLIST_EXCLUDE_TEAMCOLORS])}
                for k, v in pdev.items()
            },
        }

    d = row['crawl_date']
    return jsonify({'success': True, 'date': f"{d.month}월 {d.day}일", 'data': data, 'prev': prev})

# ===== 스쿼드 메이커 캡처용 이미지 통로 =====
# 넥슨 이미지를 우리 서버를 거쳐 전달 (브라우저 보안 규칙 때문에 캡처 시 필요)
IMG_PROXY_HOSTS = ('nexoncdn.co.kr', 'nexon.com')
IMG_PROXY_MAX_BYTES = 3 * 1024 * 1024        # 이미지 1장 최대 크기
IMG_CACHE_MAX_BYTES = 24 * 1024 * 1024       # 서버가 기억해 두는 이미지 총량 (넘으면 오래 안 쓴 것부터 지움)
IMG_CACHE_TTL = 24 * 3600                    # 하루 지나면 다시 받아 옴
IMG_BATCH_MAX_URLS = 60                      # 묶어 받기 한 번에 최대 장수
IMG_BATCH_THREADS = 8                        # 넥슨에서 동시에 받는 장수

from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
_img_cache = OrderedDict()                   # url -> (저장 시각, Content-Type, 데이터)
_img_cache_bytes = 0
_img_cache_lock = threading.Lock()


def img_proxy_allowed(url):
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or '').lower()
    return parsed.scheme in ('http', 'https') and any(host == h or host.endswith('.' + h) for h in IMG_PROXY_HOSTS)


def fetch_proxy_image(url):
    """넥슨 이미지 받아 오기 (서버 기억 우선). 실패하면 None"""
    global _img_cache_bytes
    now = time.time()
    with _img_cache_lock:
        hit = _img_cache.get(url)
        if hit and now - hit[0] < IMG_CACHE_TTL:
            _img_cache.move_to_end(url)
            return hit[1], hit[2]
    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0 (FCOnQ image proxy)'})
        with urllib.request.urlopen(req, timeout=8) as r:
            ctype = r.headers.get('Content-Type', '')
            data = r.read(IMG_PROXY_MAX_BYTES + 1)
    except Exception:
        return None
    if not ctype.startswith('image/') or len(data) > IMG_PROXY_MAX_BYTES:
        return None
    with _img_cache_lock:
        old = _img_cache.pop(url, None)
        if old:
            _img_cache_bytes -= len(old[2])
        _img_cache[url] = (now, ctype, data)
        _img_cache_bytes += len(data)
        while _img_cache_bytes > IMG_CACHE_MAX_BYTES and _img_cache:
            _, (_, _, d) = _img_cache.popitem(last=False)
            _img_cache_bytes -= len(d)
    return ctype, data


@app.route('/img_proxy')
def img_proxy():
    url = request.args.get('url', '')
    if not img_proxy_allowed(url):
        abort(400)
    got = fetch_proxy_image(url)
    if not got:
        abort(404)
    resp = Response(got[1], mimetype=got[0])
    resp.headers['Cache-Control'] = 'public, max-age=86400'
    return resp


@app.route('/api/img_proxy_batch', methods=['POST'])
def img_proxy_batch():
    """캡처용 이미지 묶어 받기: 브라우저는 1번만 요청, 서버가 넥슨에서 동시에 받아 한꺼번에 돌려줌
    응답: {url: 'data:image/...;base64,...' 또는 null}"""
    data = request.get_json(silent=True) or {}
    urls = [u for u in (data.get('urls') or []) if isinstance(u, str)]
    urls = list(dict.fromkeys(u for u in urls if img_proxy_allowed(u)))[:IMG_BATCH_MAX_URLS]
    if not urls:
        return jsonify({})
    with ThreadPoolExecutor(max_workers=min(IMG_BATCH_THREADS, len(urls))) as pool:
        results = list(pool.map(fetch_proxy_image, urls))
    out = {}
    for u, got in zip(urls, results):
        out[u] = f"data:{got[0].split(';')[0]};base64,{base64.b64encode(got[1]).decode()}" if got else None
    return jsonify(out)

@app.route('/api/squad_tierlist_teamcolors')
def squad_tierlist_teamcolors():
    """스쿼드 메이커 픽률 자동 완성: 팀컬러 순위 (bucket이 있으면 해당 구단가치 구간 기준)"""
    bucket = request.args.get('bucket', '').strip()
    cache_key = ('squad_teamcolors', bucket)
    cached = tierlist_cache_get(cache_key)
    if cached is not None:
        return jsonify(cached)

    conn = get_db_connection()
    try:
        cur = conn.cursor()
        cur.execute("""
            SELECT x->'_order' AS tc_order, x->'_logos' AS tc_logos, x->'_usage' AS tc_usage
            FROM (
                -- full_data를 한 번만 풀어서 필요한 키만 꺼냄 (홈 요약과 같은 방식)
                SELECT (SELECT jsonb_object_agg(key, value) FROM jsonb_each(full_data)
                        WHERE key IN ('_order', '_logos', '_usage')) AS x
                FROM card_tierlist_rankings
                ORDER BY crawl_date DESC, id DESC
                LIMIT 1
            ) t
        """)
        result = cur.fetchone()

        # 구단가치 구간 데이터 (없는 구간이면 전체로)
        gd = None
        if bucket:
            cur.execute("""
                SELECT full_data->'_order' AS tc_order, full_data->'_logos' AS tc_logos,
                       full_data->'_usage' AS tc_usage
                FROM card_tierlist_gd
                WHERE bucket = %s
            """, (bucket,))
            gd = cur.fetchone()

        cur.execute("SELECT team_name, logo_url FROM team_logos")
        table_logos = {row['team_name']: row['logo_url'] for row in cur.fetchall()}
        cur.close()
    finally:
        conn.close()
    crawled_logos = (result['tc_logos'] if result else None) or {}
    gd_logos = (gd['tc_logos'] if gd else None) or {}
    logos = {**crawled_logos, **gd_logos, **table_logos}

    src = gd or result
    if not src:
        return jsonify({'success': False}), 404
    order = src['tc_order'] or []
    order = [tc for tc in order if tc not in TIERLIST_EXCLUDE_TEAMCOLORS]
    usage = src['tc_usage'] or {}
    if usage:
        order = [tc for tc in order if usage.get(tc, 0) >= TIERLIST_MIN_USERS]
    data = {'success': True, 'order': order, 'logos': logos, 'bucket': bucket if gd else ''}
    tierlist_cache_set(cache_key, data)
    return jsonify(data)

@app.route('/api/squad_tierlist_cards')
def squad_tierlist_cards():
    """스쿼드 메이커용 특정 팀컬러 카드 데이터 반환 (bucket이 있으면 해당 구단가치 구간 기준)"""
    teamcolor = request.args.get('teamcolor', '').strip()
    bucket = request.args.get('bucket', '').strip()
    with_hover = request.args.get('hover') == '1'   # 미니 티어리스트: 카드별 급여·신규 특성도 함께
    if not teamcolor:
        return jsonify({'success': False}), 400
    cache_key = ('squad_cards', teamcolor, bucket, with_hover)
    cached = tierlist_cache_get(cache_key)
    if cached is not None:
        return jsonify(cached)

    conn = get_db_connection()
    try:
        cur = conn.cursor()

        result = None
        if bucket:
            cur.execute("""
                SELECT full_data->%s AS tc_data
                FROM card_tierlist_gd
                WHERE bucket = %s
            """, (teamcolor, bucket))
            result = cur.fetchone()

        if not result:   # 전체 기준 (또는 없는 구간이면 전체로)
            cur.execute("""
                SELECT (SELECT value FROM jsonb_each(full_data) WHERE key = %s) AS tc_data
                FROM card_tierlist_rankings
                ORDER BY crawl_date DESC, id DESC
                LIMIT 1
            """, (teamcolor,))
            result = cur.fetchone()

        # 미니 티어리스트용: 화면에 나올 카드(포지션별 상위 20장)의 급여·신규 특성·가격 (카드 티어리스트와 같은 방식)
        hover_map, price_map = {}, {}
        if with_hover and result and result['tc_data']:
            pairs = {(int(c['spid']), c['buildup']) for cards in result['tc_data'].values() for c in cards[:20]}
            hover_map, price_map = card_hover_price_maps(cur, pairs)

        cur.close()
    finally:
        conn.close()
    if not result or not result['tc_data']:
        return jsonify({'success': False}), 404
    data = {'success': True, 'data': result['tc_data']}
    if with_hover:
        # 미니 티어리스트는 포지션별 20장까지만 보여주므로 나머지는 보내지 않음 (응답·캐시 크기 줄이기)
        data['data'] = {pos: cards[:20] for pos, cards in result['tc_data'].items()}
        data['hover_map'] = hover_map
        data['price_map'] = price_map
    tierlist_cache_set(cache_key, data)
    return jsonify(data)


@app.route('/api/squad_cards_batch', methods=['POST'])
def squad_cards_batch():
    spids = request.json.get('spids', [])
    if not spids:
        return jsonify([])
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("""
        SELECT spid, player_name, season_name, overall, position,
               COALESCE(full_data->'image_info'->>'mini_faceon',
                        full_data->'image_info'->>'mini_faceon_high') as image,
               full_data->'image_info'->>'mini_faceon_high' as image_high,
               full_data->'image_info'->>'season_img' as season_img,
               full_data->'game_info'->>'salary' as salary,
               full_data->'stats_info'->'position_overall' as position_overall,
               full_data->'stats_info'->'main_overall'->>'card_position' as card_position,
               full_data->'game_info'->'traits' as traits,
               full_data->'game_info'->>'preferred_foot' as preferred_foot,
               full_data->'game_info'->>'weak_foot' as weak_foot
        FROM player_cards
        WHERE spid = ANY(%s)
    """, (spids,))
    cards = [dict(row) for row in cur.fetchall()]
    cur.close()
    conn.close()
    return jsonify(cards)

@app.route('/api/ranker_squad_list')
def ranker_squad_list():
    """랭커 스쿼드 목록 반환 (팀컬러 + 구단가치 범위 필터)"""
    teamcolor = request.args.get('teamcolor', '').strip()
    min_val = request.args.get('min', 0, type=int)
    max_val = request.args.get('max', 0, type=int)
    if not teamcolor:
        return jsonify({'success': False}), 400

    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("""
        SELECT (SELECT value FROM jsonb_each(squad_full_data) WHERE key = %s) AS tc_data
        FROM card_tierlist_rankings
        ORDER BY crawl_date DESC, id DESC
        LIMIT 1
    """, (teamcolor,))
    result = cur.fetchone()
    cur.close()
    conn.close()

    if not result or not result['tc_data']:
        return jsonify({'success': True, 'data': []})

    rankers = result['tc_data']
    if max_val > 0:
        rankers = [r for r in rankers if min_val <= r.get('squad_value', 0) <= max_val]

    # 순위 오름차순 정렬, 최대 50명
    # nickname 중복 제거 (rank 낮은 것 우선)
    seen = {}
    for r in sorted(rankers, key=lambda x: x['rank']):
        if r['nickname'] not in seen:
            seen[r['nickname']] = r
    rankers = list(seen.values())[:50]
    return jsonify({'success': True, 'data': rankers})


@app.route('/api/ranker_squad_detail')
def ranker_squad_detail():
    """특정 랭커 스쿼드 상세 정보 반환 (최근 공식경기 위치가 있으면 그 위치로 재배치)"""
    teamcolor = request.args.get('teamcolor', '').strip()
    rank = request.args.get('rank', 0, type=int)
    if not teamcolor or not rank:
        return jsonify({'success': False}), 400

    cache_key = ('ranker_detail', teamcolor, rank)   # 같은 랭커 상세는 10분 동안 재사용
    cached = tierlist_cache_get(cache_key)
    if cached is not None:
        return jsonify(cached)

    conn = get_db_connection()
    try:
        cur = conn.cursor()
        cur.execute("""
            SELECT crawl_date, (SELECT value FROM jsonb_each(squad_full_data) WHERE key = %s) AS tc_data
            FROM card_tierlist_rankings
            ORDER BY crawl_date DESC, id DESC
            LIMIT 1
        """, (teamcolor,))
        result = cur.fetchone()

        if not result or not result['tc_data']:
            return jsonify({'success': False}), 404

        ranker = next((r for r in result['tc_data'] if r['rank'] == rank), None)
        if not ranker:
            return jsonify({'success': False}), 404

        # PS 작업: 같은 날짜의 위치 보정 결과가 있으면 위치만 바꿔서 내보냄
        pos_map = None
        try:
            cur.execute("SELECT data->%s AS pos FROM ranker_positions WHERE crawl_date = %s",
                        (ranker.get('nickname', ''), result['crawl_date']))
            row = cur.fetchone()
            pos_map = row['pos'] if row else None
        except Exception:
            conn.rollback()   # 위치 테이블에 문제가 있어도 기존 A1 배치로 정상 동작

        if pos_map:
            ranker = dict(ranker)
            ranker['squad'] = [{**c, 'position': pos_map.get(str(c['spid']), c['position'])}
                               for c in ranker.get('squad', [])]

        cur.close()
    finally:
        conn.close()

    data = {'success': True, 'data': ranker}
    tierlist_cache_set(cache_key, data)
    return jsonify(data)

@app.route('/api/ranker_squad_list_all')
def ranker_squad_list_all():
    """전체 팀컬러 통합 랭커 목록 반환 (구단가치 범위 + 팀컬러 필터, 서버 전체 순위 기준 정렬)"""
    min_val = request.args.get('min', 0, type=int)
    max_val = request.args.get('max', 0, type=int)
    tc_filter_raw = request.args.get('teamcolors', '', type=str)
    tc_filter = set(t for t in tc_filter_raw.split(',') if t)

    # 같은 조건이면 10분 동안 결과 재사용 (팀컬러는 고른 순서와 상관없이 같은 조합으로)
    # 원본 덩어리(약 50MB)는 기억하지 않고 최종 결과만 기억 → 메모리 부담 거의 없음
    cache_key = ('ranker_all', min_val, max_val, tuple(sorted(tc_filter)))
    cached = tierlist_cache_get(cache_key)
    if cached is not None:
        return jsonify(cached)

    conn = get_db_connection()
    try:
        cur = conn.cursor()
        cur.execute("""
            SELECT squad_full_data
            FROM card_tierlist_rankings
            ORDER BY crawl_date DESC, id DESC
            LIMIT 1
        """)
        result = cur.fetchone()
        cur.close()
    finally:
        conn.close()

    if not result or not result['squad_full_data']:
        return jsonify({'success': True, 'data': []})

    all_data = result['squad_full_data']
    combined = []
    
    for tc, rankers in all_data.items():
        if tc == '_order' or not isinstance(rankers, list):
            continue
        if tc_filter and tc not in tc_filter:
            continue
        filtered = rankers
        if max_val > 0:
            filtered = [r for r in filtered if min_val <= r.get('squad_value', 0) <= max_val]
        # 미완성 스쿼드(팀갈 중 등) 제외: 홈 화면과 같은 기준
        filtered = [r for r in filtered if is_complete_squad(r)]

        # 팀컬러 내 nickname 중복 제거 (rank 낮은 것 우선)
        seen = {}
        for r in sorted(filtered, key=lambda x: x['rank']):
            if r['nickname'] not in seen:
                seen[r['nickname']] = r
        for r in seen.values():
            r['teamcolor'] = tc
            combined.append(r)

    # 서버 전체 순위 기준 오름차순 정렬, 최대 100명
    combined = sorted(combined, key=lambda x: x['rank'])[:100]
    data = {'success': True, 'data': combined}
    tierlist_cache_set(cache_key, data)
    return jsonify(data)

@app.route('/api/get_all_formation_data')
def get_all_formation_data():
    """모든 날짜의 포메이션 데이터 반환 (최근 6개)"""
    ranking = request.args.get('ranking', '10000')
    
    conn = get_db_connection()
    cur = conn.cursor()
    
    # 최근 6개 날짜 데이터 가져오기 (5배수 간격)
    cur.execute("""
        SELECT crawl_date, full_data 
        FROM formation_rankings 
        ORDER BY crawl_date DESC 
        LIMIT 6
    """)
    
    results = []
    for row in cur.fetchall():
        date = row['crawl_date'].strftime('%m-%d')  # MM-DD 형식
        full_data = row['full_data']
        
        # 해당 ranking_range 찾기
        for dataset in full_data:
            if dataset['ranking_range'] == f'1-{ranking}':
                results.append({
                    'date': date,
                    'formations': dataset['formations'][:10]  # 상위 10개
                })
                break
    
    # 날짜순 정렬 (오래된 것부터)
    results.reverse()
    
    cur.close()
    conn.close()
    
    return jsonify({'success': True, 'data': results})


@app.route('/squad_maker')
def squad_maker():
    """스쿼드 메이커 페이지"""
    share_param = request.args.get('share', '')
    is_logged_in = 'user_id' in session
    if share_param:
        og_title = "FCOnQ : 공유된 스쿼드"
        og_description = "공유된 FC온라인 스쿼드를 확인해보세요!"
    else:
        og_title = "FCOnQ : FC온라인 스쿼드 메이커"
        og_description = "픽률 자동 완성 · 랭커 스쿼드 · 구단주 검색 · 팀컬러 계산"

    conn = get_db_connection()
    try:
        cur = conn.cursor()
        cur.execute("SELECT trait_name FROM player_traits WHERE trait_type = 'new' ORDER BY trait_name")
        new_traits = [row['trait_name'] for row in cur.fetchall()]
        # 미니 티어리스트 카드의 시즌 아이콘용 (시즌 번호 → 이미지)
        cur.execute("SELECT season_id, season_img_url FROM seasons")
        season_logos = {str(row['season_id']): row['season_img_url'] for row in cur.fetchall()}
        cur.close()
    finally:
        conn.close()

    return render_template('squad_maker.html', og_title=og_title, og_description=og_description,
                           is_logged_in=is_logged_in, new_traits=new_traits, season_logos=season_logos)


@app.route('/api/user_squad/save', methods=['POST'])
def user_squad_save():
    if 'user_id' not in session:
        return jsonify({'error': 'unauthorized'}), 401
    data = request.json
    name = data.get('name', '').strip()
    squad_data = data.get('squad_data')
    if not name or not squad_data:
        return jsonify({'error': 'invalid data'}), 400
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM user_squads WHERE user_id = %s", (session['user_id'],))
            count = cur.fetchone()['count']
            if count >= 30:
                return jsonify({'error': '최대 30개까지 저장 가능합니다'}), 400
            cur.execute("""
                INSERT INTO user_squads (user_id, name, squad_data, created_at)
                VALUES (%s, %s, %s, NOW())
                RETURNING id
            """, (session['user_id'], name, json.dumps(squad_data)))
            new_id = cur.fetchone()['id']
        conn.commit()
    return jsonify({'success': True, 'id': new_id})

@app.route('/api/user_squad/load', methods=['GET'])
def user_squad_load():
    if 'user_id' not in session:
        return jsonify({'error': 'unauthorized'}), 401
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT id, name, squad_data, created_at
                FROM user_squads WHERE user_id = %s
                ORDER BY created_at DESC
            """, (session['user_id'],))
            squads = cur.fetchall()
    return jsonify([{
        'id': s['id'],
        'name': s['name'],
        'squad_data': s['squad_data'],
        'created_at': s['created_at'].strftime('%Y-%m-%d %H:%M')
    } for s in squads])

@app.route('/api/user_squad/delete', methods=['POST'])
def user_squad_delete():
    if 'user_id' not in session:
        return jsonify({'error': 'unauthorized'}), 401
    data = request.json or {}
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            if data.get('all'):
                # 전체 삭제
                cur.execute("DELETE FROM user_squads WHERE user_id = %s", (session['user_id'],))
            else:
                # 선택 삭제 (예전 방식 id 하나도 지원)
                ids = data.get('ids')
                if ids is None and data.get('id') is not None:
                    ids = [data.get('id')]
                ids = [int(i) for i in (ids or []) if str(i).isdigit()]
                if not ids:
                    return jsonify({'error': '삭제할 스쿼드를 선택해주세요.'}), 400
                cur.execute("""
                    DELETE FROM user_squads WHERE id = ANY(%s) AND user_id = %s
                """, (ids, session['user_id']))
        conn.commit()
    return jsonify({'success': True})


_new_trait_cache = {'names': None, 'time': None}


def get_new_trait_names(cur):
    """신규 특성 이름 목록 (10분간 재사용)"""
    now = datetime.now()
    if _new_trait_cache['names'] is not None and (now - _new_trait_cache['time']).total_seconds() < 600:
        return _new_trait_cache['names']
    cur.execute("SELECT trait_name FROM player_traits WHERE trait_type = 'new'")
    names = set(r['trait_name'] for r in cur.fetchall())
    _new_trait_cache['names'], _new_trait_cache['time'] = names, now
    return names


def add_new_traits(cur, cards):
    """카드 목록에 신규 특성만 골라 new_traits 로 추가 (스쿼드 메이커 검색 목록 아이콘용)"""
    names = get_new_trait_names(cur)
    for c in cards:
        c['new_traits'] = [t for t in (c.get('traits') or []) if t in names]
    return cards


@app.route('/api/squad_search')
def squad_search():
    """스쿼드 메이커 선수 검색 API"""
    term = request.args.get('q', '').strip()
    pos = request.args.get('pos', '').strip()
    
    if not term:
        return jsonify([])
    
    conn = get_db_connection()
    try:
        cur = conn.cursor()
        
        query = """
            SELECT spid, player_name, season_name, overall, position,
                   COALESCE(full_data->'image_info'->>'mini_faceon', full_data->'image_info'->>'mini_faceon_high') as image,
                   full_data->'image_info'->>'season_img' as season_img,
                   full_data->'game_info'->>'salary' as salary,
                   full_data->'image_info'->>'mini_faceon_high' as image_high,
                   full_data->'stats_info'->'position_overall' as position_overall,
                   full_data->'game_info'->'traits' as traits,
                   full_data->'game_info'->>'preferred_foot' as preferred_foot,
                   full_data->'game_info'->>'weak_foot' as weak_foot
            FROM player_cards
            WHERE player_name ILIKE %s
            ORDER BY overall DESC
            LIMIT 100
        """
        cur.execute(query, (f"%{term}%",))
        cards = add_new_traits(cur, [dict(row) for row in cur.fetchall()])
        
        cur.close()
    finally:
        conn.close()
    
    return jsonify(cards)


@app.route('/api/squad_search_by_pid', methods=['GET', 'POST'])
def squad_search_by_pid():
    """동일 선수(pid 기준) 카드 목록 반환"""
    if request.method == 'POST':
        data = request.get_json()
        spids = data.get('spids', [])
        if not spids:
            return jsonify([])
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("""
            SELECT spid, player_name, season_name, overall, position,
                   COALESCE(full_data->'image_info'->>'mini_faceon', full_data->'image_info'->>'mini_faceon_high') as image,
                   full_data->'image_info'->>'season_img' as season_img,
                   full_data->'game_info'->>'salary' as salary,
                   full_data->'image_info'->>'mini_faceon_high' as image_high,
                   full_data->'stats_info'->'position_overall' as position_overall,
                   full_data->'game_info'->'traits' as traits,
                   full_data->'game_info'->>'preferred_foot' as preferred_foot,
                   full_data->'game_info'->>'weak_foot' as weak_foot
            FROM player_cards
            WHERE spid = ANY(%s)
        """, (spids,))
        cards = add_new_traits(cur, [dict(row) for row in cur.fetchall()])
        cur.close()
        conn.close()
        return jsonify(cards)

    # GET: 기존 단일 spid 조회
    spid = request.args.get('spid', '').strip()
    if not spid or len(spid) < 9:
        return jsonify([])
    pid = spid[-6:]
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("""
        SELECT spid, player_name, season_name, overall, position,
               COALESCE(full_data->'image_info'->>'mini_faceon', full_data->'image_info'->>'mini_faceon_high') as image,
               full_data->'image_info'->>'season_img' as season_img,
               full_data->'game_info'->>'salary' as salary,
               full_data->'image_info'->>'mini_faceon_high' as image_high,
               full_data->'stats_info'->'position_overall' as position_overall,
               full_data->'game_info'->'traits' as traits,
               full_data->'game_info'->>'preferred_foot' as preferred_foot,
               full_data->'game_info'->>'weak_foot' as weak_foot
        FROM player_cards
        WHERE RIGHT(spid::text, 6) = %s
        ORDER BY overall DESC
    """, (pid,))
    cards = add_new_traits(cur, [dict(row) for row in cur.fetchall()])
    cur.close()
    conn.close()
    return jsonify(cards)

@app.route('/api/squad_teamcolor', methods=['POST'])
def squad_teamcolor():
    """스쿼드 소속 팀컬러 효과 조회"""
    data = request.get_json()
    spids = data.get('spids', [])
    if not spids:
        return jsonify([])

    conn = get_db_connection()
    cur = conn.cursor()

    cur.execute("""
        SELECT spid,
               full_data->'basic_info'->>'nation' as nation,
               full_data->'basic_info'->'club_history' as club_history,
               season_name
        FROM player_cards
        WHERE spid = ANY(%s)
    """, (spids,))
    cards = [dict(row) for row in cur.fetchall()]

    from collections import defaultdict
    import json as _json
    groups = defaultdict(set)
    season_groups = defaultdict(set)

    SPECIAL_SEASONS = {'TOTY', 'TOTS', 'ICONTM'}
    SEASON_THRESHOLDS = [3, 6, 8]
    SEASON_OVR_MAP = {1: 1, 2: 2, 3: 3}

    for card in cards:
        if card['nation']:
            nation = card['nation'].split(',')[0].strip()
            groups[nation].add(card['spid'])
        if card['club_history']:
            clubs = card['club_history'] if isinstance(card['club_history'], list) else _json.loads(card['club_history'])
            for club_item in clubs:
                club_name = club_item.get('club') if isinstance(club_item, dict) else club_item
                if club_name:
                    groups[club_name].add(card['spid'])
        if card['season_name']:
            sn = card['season_name']
            if sn.endswith('TOTY') or sn.endswith('TOTN'):
                season_key = 'TOTY'
            elif sn.endswith('TOTS'):
                season_key = 'TOTS'
            elif sn == 'ICONTM':
                season_key = 'ICONTM'
            else:
                season_key = sn
            season_groups[season_key].add(card['spid'])

    result = []

    # 국가/클럽 팀컬러
    for tc_name, tc_spids in groups.items():
        tc_spids = list(tc_spids)
        cur.execute("SELECT * FROM teamcolor_effects WHERE name = %s", (tc_name,))
        effect = cur.fetchone()
        if not effect:
            continue
        effect = dict(effect)
        cnt = len(tc_spids)
        if cnt < 3:
            continue

        thresholds = [3, 6, 8, 11]
        stage = 0
        for i, t in enumerate(thresholds[:effect['max_stage']]):
            if cnt >= t:
                stage = i + 1
        if stage == 0:
            continue

        ovr_map = {1: 1, 2: 3, 3: 3, 4: effect['ovr_bonus']}
        result.append({
            'name': effect['name'],
            'type': effect['type'],
            'image_url': effect['image_url'],
            'stage': stage,
            'max_stage': effect['max_stage'],
            'cnt': cnt,
            'spids': tc_spids,
            'ovr_bonus': ovr_map.get(stage, 0),
            'stat1_name': effect['stat1_name'] if stage >= effect['max_stage'] - 1 else None,
            'stat1_value': (2 if stage == effect['max_stage'] - 1 else effect['stat1_value']) if stage >= effect['max_stage'] - 1 else None,
            'stat2_name': effect['stat2_name'] if stage >= effect['max_stage'] - 1 else None,
            'stat2_value': (1 if stage == effect['max_stage'] - 1 else effect['stat2_value']) if stage >= effect['max_stage'] - 1 else None,
        })

    # 시즌 팀컬러
    for season_key, s_spids in season_groups.items():
        s_spids = list(s_spids)
        cnt = len(s_spids)
        if cnt < 3:
            continue

        stage = 0
        for i, t in enumerate(SEASON_THRESHOLDS):
            if cnt >= t:
                stage = i + 1

        stat1_name = stat1_value = stat2_name = stat2_value = None
        if season_key in SPECIAL_SEASONS:
            cur.execute("SELECT * FROM teamcolor_effects WHERE name = %s", (season_key,))
            effect = cur.fetchone()
            if effect:
                effect = dict(effect)
                if stage == 3:
                    stat1_name = effect['stat1_name']
                    stat1_value = effect['stat1_value']
                    stat2_name = effect['stat2_name']
                    stat2_value = effect['stat2_value']

        result.append({
            'name': season_key,
            'type': 'season',
            'image_url': None,
            'stage': stage,
            'max_stage': 3,
            'cnt': cnt,
            'spids': s_spids,
            'ovr_bonus': SEASON_OVR_MAP.get(stage, 0),
            'stat1_name': stat1_name,
            'stat1_value': stat1_value,
            'stat2_name': stat2_name,
            'stat2_value': stat2_value,
        })

    cur.close()
    conn.close()
    
    result.sort(key=lambda x: (x['stage'], x['cnt']), reverse=True)
    assigned = set()
    for tc in result:
        unique_spids = [s for s in tc['spids'] if s not in assigned]
        assigned.update(unique_spids)
        tc['display_spids'] = unique_spids  # 미페 표시용 (교집합 제외)
        # cnt와 spids는 원래 전체 인원 유지
    result = [tc for tc in result if tc['stage'] > 0]
    
    return jsonify(result)

@app.route('/api/squad_trait_teamcolor', methods=['POST'])
def squad_trait_teamcolor():
    """스쿼드 특성 팀컬러 효과 조회"""
    data = request.get_json()
    spids = data.get('spids', [])
    if not spids:
        return jsonify([])

    conn = get_db_connection()
    cur = conn.cursor()

    # spid → pid 추출
    pids = [str(spid)[-6:] for spid in spids]
    pid_to_spid = {str(spid)[-6:]: spid for spid in spids}

    # 각 특성 팀컬러별로 매칭되는 pid 파악
    cur.execute("""
        SELECT sc.name, scp.player_id
        FROM special_teamcolor_players scp
        JOIN special_teamcolors sc ON scp.teamcolor_id = sc.id
        WHERE scp.player_id = ANY(%s)
    """, (pids,))
    rows = cur.fetchall()

    from collections import defaultdict
    tc_pids = defaultdict(set)
    for row in rows:
        tc_pids[row['name']].add(row['player_id'])

    result = []
    for tc_name, matched_pids in tc_pids.items():
        cur.execute("SELECT * FROM teamcolor_effects WHERE name = %s AND type = '특성'", (tc_name,))
        effect = cur.fetchone()
        if not effect:
            continue
        effect = dict(effect)
        cnt = len(matched_pids)
        if cnt < effect['min_count']:
            continue

        matched_spids = [pid_to_spid[pid] for pid in matched_pids if pid in pid_to_spid]
        result.append({
            'name': tc_name,
            'type': 'trait',
            'image_url': effect['image_url'],
            'cnt': cnt,
            'min_count': effect['min_count'],
            'spids': matched_spids,
            'display_spids': matched_spids,
            'stat1_name': effect['stat1_name'],
            'stat1_value': effect['stat1_value'],
            'stat2_name': effect['stat2_name'],
            'stat2_value': effect['stat2_value'],
            'stat3_name': effect.get('stat3_name'),
            'stat3_value': effect.get('stat3_value'),
            'stat4_name': effect.get('stat4_name'),
            'stat4_value': effect.get('stat4_value'),
        })

    cur.close()
    conn.close()

    result.sort(key=lambda x: x['cnt'], reverse=True)
    return jsonify(result)

@app.route('/api/card_price/<int:spid>')
def card_price(spid):
    conn = get_db_connection()
    try:
        cur = conn.cursor()

        cur.execute("""
            SELECT full_data
            FROM card_price_history
            WHERE spid = %s
        """, (spid,))
        row = cur.fetchone()

        if row and row['full_data']:
            result = {}
            for boost_str, data in row['full_data'].items():
                values = data.get('values', []) if isinstance(data, dict) else data
                if values:
                    result[f'bp{boost_str}'] = values[-1]
            if result:
                cur.close()
                return jsonify(result)

        cur.execute("""
            SELECT bp1, bp2, bp3, bp4, bp5, bp6, bp7,
                   bp8, bp9, bp10, bp11, bp12, bp13
            FROM card_prices
            WHERE spid = %s
        """, (spid,))
        row = cur.fetchone()
        cur.close()
    finally:
        conn.close()

    if not row:
        return jsonify({})
    return jsonify(dict(row))

# ── 구단주명으로 스쿼드 조회 (넥슨 오픈 API) ─────────────────
NEXON_API_KEY = os.getenv('NEXON_API_KEY')
NEXON_API_BASE = 'https://open.api.nexon.com/fconline/v1'
OFFICIAL_MATCH_TYPE = 50  # 공식경기(1vs1)

# 넥슨 포지션 번호 → 스쿼드 메이커 포지션명 (28번은 후보라 제외)
NEXON_SPPOSITION = {
    0: 'GK', 1: 'SW', 2: 'RWB', 3: 'RB', 4: 'RCB', 5: 'CB', 6: 'LCB', 7: 'LB', 8: 'LWB',
    9: 'RDM', 10: 'CDM', 11: 'LDM', 12: 'RM', 13: 'RCM', 14: 'CM', 15: 'LCM', 16: 'LM',
    17: 'RAM', 18: 'CAM', 19: 'LAM', 20: 'RF', 21: 'CF', 22: 'LF', 23: 'RW', 24: 'RS',
    25: 'ST', 26: 'LS', 27: 'LW'
}
_owner_squad_cache = {}  # 같은 구단주명 반복 검색 시 3분간 재사용


def nexon_get(path, params):
    """넥슨 오픈 API 호출"""
    url = f"{NEXON_API_BASE}{path}?{urllib.parse.urlencode(params)}"
    req = urllib.request.Request(url, headers={'x-nxopen-api-key': NEXON_API_KEY})
    with urllib.request.urlopen(req, timeout=4) as res:
        return json.loads(res.read().decode('utf-8'))


@app.route('/api/owner_squad')
def owner_squad():
    """구단주명 → 최근 공식경기 출전 라인업"""
    nickname = request.args.get('nickname', '').strip()
    if not nickname:
        return jsonify({'success': False, 'message': '구단주명을 입력해주세요.'}), 400
    if not NEXON_API_KEY:
        return jsonify({'success': False, 'message': '서버 설정 오류입니다.'}), 500

    now = datetime.now()
    cached = _owner_squad_cache.get(nickname)
    if cached and (now - cached['time']).total_seconds() < 180:
        return jsonify(cached['data'])

    # 1) 구단주명 → ouid
    try:
        ouid = nexon_get('/id', {'nickname': nickname}).get('ouid')
    except urllib.error.HTTPError:
        return jsonify({'success': False, 'message': '존재하지 않는 구단주명입니다.'}), 404
    except Exception:
        return jsonify({'success': False, 'message': '넥슨 서버 응답이 없습니다. 잠시 후 다시 시도해주세요.'}), 502
    if not ouid:
        return jsonify({'success': False, 'message': '존재하지 않는 구단주명입니다.'}), 404

    # 2) 최근 공식경기 목록
    try:
        match_ids = nexon_get('/user/match', {
            'ouid': ouid, 'matchtype': OFFICIAL_MATCH_TYPE, 'offset': 0, 'limit': 3
        })
    except Exception:
        return jsonify({'success': False, 'message': '넥슨 서버 응답이 없습니다. 잠시 후 다시 시도해주세요.'}), 502
    if not match_ids:
        return jsonify({'success': False, 'message': '최근 공식경기 기록이 없습니다.'}), 404

    # 3) 최근 경기부터 확인해서 11명이 다 있는 라인업 찾기 (몰수·기권 경기 대비)
    for match_id in match_ids:
        try:
            detail = nexon_get('/match-detail', {'matchid': match_id})
        except Exception:
            continue
        me = next((m for m in detail.get('matchInfo', []) if m.get('ouid') == ouid), None)
        if not me:
            continue
        squad = []
        for p in me.get('player', []):
            pos = NEXON_SPPOSITION.get(p.get('spPosition'))
            if pos:
                squad.append({'position': pos, 'spid': p.get('spId'), 'buildup': p.get('spGrade') or 1})
        if len(squad) >= 11:
            data = {
                'success': True,
                'nickname': me.get('nickname', nickname),
                'match_date': detail.get('matchDate', ''),
                'squad': squad
            }
            if len(_owner_squad_cache) > 500:
                _owner_squad_cache.clear()
            _owner_squad_cache[nickname] = {'data': data, 'time': now}
            return jsonify(data)

    return jsonify({'success': False, 'message': '최근 공식경기에서 스쿼드 정보를 찾지 못했습니다.'}), 404

# ── 유저(구단주) 검색 (넥슨 오픈 API) ─────────────────────────
USER_SEARCH_MATCH_COUNT = 20          # 최근 공식경기 몇 개까지 보여줄지
USER_SEARCH_DIVISION_TYPES = [50, 52]  # 역대 최고 등급: 공식경기, 감독모드
_user_search_cache = {}               # 같은 구단주 반복 검색 시 3분간 재사용
_nexon_meta_cache = {}                # 등급·경기 종류 이름표 (하루 동안 재사용)


def nexon_meta(name):
    """넥슨 메타데이터 (division, matchtype) → {id: 이름}"""
    now = datetime.now()
    c = _nexon_meta_cache.get(name)
    if c and (now - c['time']).total_seconds() < 86400:
        return c['data']
    data = {}
    try:
        url = f"https://open.api.nexon.com/static/fconline/meta/{name}.json"
        req = urllib.request.Request(url, headers={'x-nxopen-api-key': NEXON_API_KEY})
        with urllib.request.urlopen(req, timeout=4) as res:
            rows = json.loads(res.read().decode('utf-8'))
        if name == 'division':
            data = {r['divisionId']: r['divisionName'] for r in rows}
        else:
            data = {r['matchtype']: r['desc'] for r in rows}
        _nexon_meta_cache[name] = {'data': data, 'time': now}
    except Exception:
        pass
    return data


def _summarize_match(detail, ouid):
    """경기 상세 → 내 기준 한 줄 요약 + 출전 라인업"""
    infos = detail.get('matchInfo', []) or []
    me = next((m for m in infos if m.get('ouid') == ouid), None)
    if not me:
        return None, None
    opp = next((m for m in infos if m.get('ouid') != ouid), {}) or {}
    md = me.get('matchDetail') or {}
    end_type = md.get('matchEndType') or 0
    row = {
        'date': detail.get('matchDate', ''),
        'result': md.get('matchResult') or '-',
        'my_goal': (me.get('shoot') or {}).get('goalTotal'),
        'opp_goal': (opp.get('shoot') or {}).get('goalTotal'),
        'opponent': opp.get('nickname', ''),
        'forfeit': end_type in (1, 2),
        'possession': md.get('possession'),
    }
    squad = _match_lineup(me)
    # 경기 상세 펼치기용: 양쪽 스쿼드 + 기록 비교 (몰수 등으로 비어 있으면 None)
    row['detail'] = {
        'my': {'nickname': me.get('nickname', ''), 'squad': squad, 'stats': _match_stats(me)},
        'opp': {'nickname': opp.get('nickname', ''), 'squad': _match_lineup(opp), 'stats': _match_stats(opp)},
    } if opp else None
    return row, squad


def _match_lineup(side):
    """경기 한쪽 팀 → 출전 라인업 [{p, spid, b}] (벤치 제외)"""
    lineup = []
    for p in side.get('player', []) or []:
        pos = NEXON_SPPOSITION.get(p.get('spPosition'))
        if pos:
            lineup.append({'p': pos, 'spid': p.get('spId'), 'b': p.get('spGrade') or 1})
    return lineup


def _match_stats(side):
    """경기 한쪽 팀 → 기록 비교용 숫자들"""
    md = side.get('matchDetail') or {}
    sh = side.get('shoot') or {}
    ps = side.get('pass') or {}
    df = side.get('defence') or {}
    shoot, goal = sh.get('shootTotal') or 0, sh.get('goalTotal') or 0
    pass_try, pass_ok = ps.get('passTry') or 0, ps.get('passSuccess') or 0
    return {
        'shoot': shoot,
        'eff_shoot': sh.get('effectiveShootTotal') or 0,
        'shoot_rate': round(goal / shoot * 100) if shoot else 0,
        'pass_rate': round(pass_ok / pass_try * 100) if pass_try else 0,
        'possession': md.get('possession') or 0,
        'corner': md.get('cornerKick') or 0,
        'tackle': df.get('tackleSuccess') or 0,
        'foul': md.get('foul') or 0,
        'offside': md.get('offsideCount') or 0,
        'yellow': md.get('yellowCards') or 0,
        'red': md.get('redCards') or 0,
        'injury': md.get('injury') or 0,
    }


@app.route('/api/user_search')
def user_search_api():
    """구단주명 → 기본 정보 + 역대 최고 등급 + 현재 스쿼드 + 최근 공식경기"""
    from concurrent.futures import ThreadPoolExecutor

    nickname = request.args.get('nickname', '').strip()
    if not nickname:
        return jsonify({'success': False, 'message': '구단주명을 입력해주세요.'}), 400
    if not NEXON_API_KEY:
        return jsonify({'success': False, 'message': '서버 설정 오류입니다.'}), 500

    now = datetime.now()
    cached = _user_search_cache.get(nickname)
    if cached and (now - cached['time']).total_seconds() < 180:
        return jsonify(cached['data'])

    # 1) 구단주명 → ouid
    try:
        ouid = nexon_get('/id', {'nickname': nickname}).get('ouid')
    except urllib.error.HTTPError:
        return jsonify({'success': False, 'message': '존재하지 않는 구단주명입니다.'}), 404
    except Exception:
        return jsonify({'success': False, 'message': '넥슨 서버 응답이 없습니다. 잠시 후 다시 시도해주세요.'}), 502
    if not ouid:
        return jsonify({'success': False, 'message': '존재하지 않는 구단주명입니다.'}), 404

    def safe(path, params, default):
        try:
            return nexon_get(path, params)
        except Exception:
            return default

    # 2) 기본 정보 / 최고 등급 / 경기 목록 / 메타데이터를 동시에
    with ThreadPoolExecutor(max_workers=5) as ex:
        f_basic = ex.submit(safe, '/user/basic', {'ouid': ouid}, {})
        f_div = ex.submit(safe, '/user/maxdivision', {'ouid': ouid}, [])
        f_match = ex.submit(safe, '/user/match', {
            'ouid': ouid, 'matchtype': OFFICIAL_MATCH_TYPE, 'offset': 0, 'limit': USER_SEARCH_MATCH_COUNT
        }, [])
        f_dmeta = ex.submit(nexon_meta, 'division')
        f_mmeta = ex.submit(nexon_meta, 'matchtype')
        basic, divs, match_ids = f_basic.result(), f_div.result(), f_match.result()
        div_names, type_names = f_dmeta.result(), f_mmeta.result()

    # 3) 경기 상세를 동시에 (최근 순서 유지)
    details = []
    if match_ids:
        with ThreadPoolExecutor(max_workers=10) as ex:
            details = list(ex.map(lambda mid: safe('/match-detail', {'matchid': mid}, None), match_ids))

    matches, squad, squad_date = [], [], ''
    for d in details:
        if not d:
            continue
        row, lineup = _summarize_match(d, ouid)
        if not row:
            continue
        matches.append(row)
        if not squad and len(lineup) >= 11:   # 11명이 다 있는 가장 최근 경기의 라인업
            squad, squad_date = lineup, row['date']

    # 4) 라인업 카드 이름·시즌·신규 특성 (홈 랭커 스쿼드와 같은 방식)
    if squad:
        spids = [int(p['spid']) for p in squad if p.get('spid')]
        conn = get_db_connection()
        cur = conn.cursor()
        try:
            cur.execute("SELECT season_id, season_img_url FROM seasons")
            season_imgs = {str(r['season_id']): r['season_img_url'] for r in cur.fetchall()}
            cur.execute("SELECT trait_name FROM player_traits WHERE trait_type = 'new'")
            new_traits = set(r['trait_name'] for r in cur.fetchall())
            cur.execute(
                "SELECT spid, player_name, full_data->'game_info'->'traits' AS traits FROM player_cards WHERE spid = ANY(%s)",
                (spids,)
            )
            names, traits = {}, {}
            for r in cur.fetchall():
                names[str(r['spid'])] = (r['player_name'] or '').strip().split(' ')[-1]
                found = next((t for t in (r['traits'] or []) if t in new_traits), None)
                if found:
                    traits[str(r['spid'])] = found
        finally:
            cur.close()
            conn.close()
        for p in squad:
            sp = str(p.get('spid') or '')
            p['season'] = season_imgs.get(sp[:3], '')
            p['name'] = names.get(sp, '')
            p['trait'] = traits.get(sp)

    # 5) 역대 최고 등급 (공식경기·감독모드)
    best = []
    for d in divs or []:
        mt = d.get('matchType')
        if mt in USER_SEARCH_DIVISION_TYPES:
            best.append({
                'type': type_names.get(mt, '공식경기' if mt == 50 else '감독모드'),
                'type_id': mt,
                'division': div_names.get(d.get('division'), '-'),
                'date': (d.get('achievementDate') or '')[:10],
            })
    best.sort(key=lambda x: USER_SEARCH_DIVISION_TYPES.index(x['type_id']))

    data = {
        'success': True,
        'nickname': basic.get('nickname') or nickname,
        'level': basic.get('level'),
        'best': best,
        'squad': squad,
        'squad_date': squad_date,
        'matches': matches,
    }
    if len(_user_search_cache) > 500:
        _user_search_cache.clear()
    _user_search_cache[nickname] = {'data': data, 'time': now}
    return jsonify(data)


# ===== 유저 검색: 현재 시즌 등급 (넥슨 공홈 프로필에서 읽어옴) =====
FCO_WEB = 'https://fconline.nexon.com'
FCO_WEB_HEADERS = {
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
                  '(KHTML, like Gecko) Chrome/120.0 Safari/537.36',
}
# 공홈 등급 아이콘 번호(ico_rankN) → 등급 이름
FCO_RANK_NAMES = [
    '슈퍼 챔피언스', '챔피언스', '슈퍼 챌린저', '챌린저 1부', '챌린저 2부', '챌린저 3부',
    '마스터 1부', '마스터 2부', '마스터 3부', '월드클래스 1부', '월드클래스 2부', '월드클래스 3부',
    '프로 1부', '프로 2부', '프로 3부', '세미프로 1부', '세미프로 2부', '세미프로 3부',
    '유망주 1부', '유망주 2부', '유망주 3부',
]
_user_sn_cache = {}       # 구단주명 → 공홈 고유번호 (잘 안 바뀜)
_user_season_cache = {}   # 구단주명 → 시즌 정보 (10분)


def _fco_web_get(url, referer=None):
    headers = dict(FCO_WEB_HEADERS)
    if referer:
        headers.update({'Referer': referer, 'X-Requested-With': 'XMLHttpRequest'})
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=6) as res:
        return res.geturl(), res.read().decode('utf-8', 'ignore')


def _fco_find_sn(nickname):
    if nickname in _user_sn_cache:
        return _user_sn_cache[nickname]
    final_url, html = _fco_web_get(
        FCO_WEB + '/profile/common/PopProfile?strCharacterName=' + urllib.parse.quote(nickname))
    m = re.search(r'/popup/(\d+)', final_url) or re.search(r'id="hidGuestSN" value="(\d+)"', html)
    sn = m.group(1) if m else None
    if sn:
        if len(_user_sn_cache) > 5000:
            _user_sn_cache.clear()
        _user_sn_cache[nickname] = sn
    return sn


def _fco_rank(src):
    """아이콘 주소 → {icon, tier}  (ico_rank_default = 등급 없음)"""
    if not src:
        return None
    m = re.search(r'ico_rank(\d+)', src)
    idx = int(m.group(1)) if m else None
    tier = FCO_RANK_NAMES[idx] if idx is not None and idx < len(FCO_RANK_NAMES) else None
    return {'icon': src, 'tier': tier}


def _fco_parse_season(html):
    """경기 기록 '팀' 탭 → 현재 시즌 / 지난 시즌 / 역대 최고"""
    def block(name):
        m = re.search(r'season_grade_info__' + name + r'"(.*?)(?=season_grade_info__|info_range_set|$)', html, re.S)
        if not m:
            return None
        part = m.group(1)
        cur = re.search(r'grade_current">\s*<img src="([^"]+)"', part)
        last = re.search(r'grade_last">\s*<img src="([^"]+)"', part)
        desc = re.search(r'grade_desc">(.*?)</div>', part, re.S)
        text = re.sub(r'<[^>]+>', '', desc.group(1)).strip() if desc else ''
        text = re.sub(r'\s+', ' ', text)
        return {
            'rank': _fco_rank(cur.group(1) if cur else None),
            'season_best': _fco_rank(last.group(1) if last else None),
            'text': text,
        }
    out = {'current': block('current'), 'last': block('last'), 'best': block('best')}
    return out if out['current'] else None


@app.route('/api/user_season')
def user_season_api():
    """구단주명 → 공식경기·감독모드 현재 시즌 등급/전적 (실패하면 success False, 화면은 그 칸만 숨김)"""
    from concurrent.futures import ThreadPoolExecutor
    import random

    nickname = request.args.get('nickname', '').strip()
    if not nickname:
        return jsonify({'success': False}), 400

    now = datetime.now()
    cached = _user_season_cache.get(nickname)
    if cached and (now - cached['time']).total_seconds() < 600:
        return jsonify(cached['data'])

    try:
        sn = _fco_find_sn(nickname)
    except Exception:
        sn = None
    if not sn:
        return jsonify({'success': False})

    def one(mode):
        try:
            _, html = _fco_web_get(
                f'{FCO_WEB}/Profile/Stat/TeamInfo/{sn}?n1Type={mode}&rd={random.random()}',
                referer=f'{FCO_WEB}/profile/stat/popup/{sn}')
            return _fco_parse_season(html)
        except Exception:
            return None

    with ThreadPoolExecutor(max_workers=2) as ex:
        official, manager = ex.map(one, [50, 52])

    data = {'success': bool(official or manager), 'modes': {'50': official, '52': manager}}
    if data['success']:
        if len(_user_season_cache) > 500:
            _user_season_cache.clear()
        _user_season_cache[nickname] = {'data': data, 'time': now}
    return jsonify(data)


# ===== 사이트 사용량 집계 (어제 티어리스트 조회 · 스쿼드 제작·조회 · 선수 정보 조회) =====
# 화면이 /api/stat_hit 로 "1회" 신호를 보내면 날짜(한국시간)별로 더해 둠
SITE_STAT_METRICS = {'tierlist', 'squad', 'card'}
_site_stat_buffer = defaultdict(int)       # (날짜, 항목) → 아직 DB에 안 넣은 횟수
_site_stat_last_flush = [time.time()]
_site_stat_table_ready = [False]
_site_stat_ip_hits = {}                    # (IP, 항목, 분) → 횟수 (같은 사람 연타 방지)
_site_stat_cache = {'time': 0, 'data': None}
SITE_STAT_FLUSH_SEC = 30                   # 30초마다 모아서 DB에 반영
SITE_STAT_IP_PER_MIN = 20                  # 한 사람이 1분에 한 항목으로 셀 수 있는 최대 횟수


def _site_stat_kst_date():
    return datetime.now(pytz.timezone('Asia/Seoul')).date()


def _site_stat_ensure_table(cur):
    if _site_stat_table_ready[0]:
        return
    cur.execute("""
        CREATE TABLE IF NOT EXISTS site_daily_stats (
            stat_date DATE NOT NULL,
            metric VARCHAR(30) NOT NULL,
            count INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (stat_date, metric)
        )
    """)
    _site_stat_table_ready[0] = True


def _site_stat_flush(force=False):
    if not _site_stat_buffer:
        return
    if not force and time.time() - _site_stat_last_flush[0] < SITE_STAT_FLUSH_SEC:
        return
    rows = list(_site_stat_buffer.items())
    _site_stat_buffer.clear()
    _site_stat_last_flush[0] = time.time()
    conn = None
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        _site_stat_ensure_table(cur)
        execute_values(cur, """
            INSERT INTO site_daily_stats (stat_date, metric, count) VALUES %s
            ON CONFLICT (stat_date, metric)
            DO UPDATE SET count = site_daily_stats.count + EXCLUDED.count
        """, [(d, m, c) for (d, m), c in rows])
        conn.commit()
        cur.close()
    except Exception as e:
        print(f"사용량 집계 저장 실패: {e}")
        for k, c in rows:                  # 실패하면 다음 기회에 다시 넣기
            _site_stat_buffer[k] += c
    finally:
        if conn:
            conn.close()


import atexit
atexit.register(lambda: _site_stat_flush(force=True))   # 서버 재시작 직전 남은 횟수 저장


@app.route('/api/stat_hit', methods=['POST'])
def site_stat_hit():
    data = request.get_json(silent=True) or {}
    metric = data.get('m')
    if metric not in SITE_STAT_METRICS:
        return jsonify({'ok': False}), 400

    minute = int(time.time() // 60)
    key = (get_client_ip(), metric, minute)
    if len(_site_stat_ip_hits) > 20000:
        _site_stat_ip_hits.clear()
    _site_stat_ip_hits[key] = _site_stat_ip_hits.get(key, 0) + 1
    if _site_stat_ip_hits[key] <= SITE_STAT_IP_PER_MIN:
        _site_stat_buffer[(_site_stat_kst_date(), metric)] += 1
    _site_stat_flush()
    return jsonify({'ok': True})


@app.route('/api/site_stats')
def site_stats_api():
    """어제(한국시간) 사용량 — 홈·커뮤니티 상단 띠에 표시 (10분 캐시)"""
    if _site_stat_cache['data'] and time.time() - _site_stat_cache['time'] < 600:
        return jsonify(_site_stat_cache['data'])
    _site_stat_flush(force=True)
    yesterday = _site_stat_kst_date() - timedelta(days=1)
    counts = {m: 0 for m in SITE_STAT_METRICS}
    conn = None
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        _site_stat_ensure_table(cur)
        conn.commit()
        cur.execute("SELECT metric, count FROM site_daily_stats WHERE stat_date = %s", (yesterday,))
        for row in cur.fetchall():
            counts[row['metric']] = row['count']
        cur.close()
    except Exception as e:
        print(f"사용량 집계 조회 실패: {e}")
        return jsonify({'success': False})
    finally:
        if conn:
            conn.close()
    data = {'success': True, 'date': yesterday.isoformat(), 'counts': counts}
    _site_stat_cache.update(time=time.time(), data=data)
    return jsonify(data)


# ===== 알림 (내 글에 달린 댓글·내 댓글에 달린 답글·내 글 추천·내 스쿼드 평가, 최근 7일) =====
# 비회원: 이 브라우저 세션에 기록된 내 글·댓글 / 회원: 계정 기준 (어느 기기에서나)
NOTI_DAYS = 7
NOTI_LIMIT = 30


@app.route('/api/notifications')
def notifications_api():
    user_id = session.get('user_id')
    my_posts = set(session.get('my_posts', []))
    my_comments = set(session.get('my_comments', []))
    if not user_id and not my_posts and not my_comments:
        return jsonify({'active': False, 'items': []})   # 글·댓글을 쓴 적 없으면 알림 아이콘도 숨김

    conn = None
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        since = datetime.now(pytz.UTC) - timedelta(days=NOTI_DAYS)
        if user_id:
            cur.execute("SELECT id FROM community.posts WHERE user_id = %s AND created_at > %s - interval '60 days'",
                        (user_id, since))
            my_posts |= {r['id'] for r in cur.fetchall()}
            cur.execute("SELECT id FROM community.comments WHERE user_id = %s AND created_at > %s - interval '60 days'",
                        (user_id, since))
            my_comments |= {r['id'] for r in cur.fetchall()}
        if not my_posts and not my_comments:
            return jsonify({'active': bool(user_id), 'items': []})

        ensure_reply_to_column(cur)
        conn.commit()
        cur.execute("""
            SELECT c.id, c.post_id, c.parent_comment_id, c.reply_to_id, c.author, c.user_id, c.content,
                   c.created_at::timestamptz AS created_at,   -- 시간대 포함 (없으면 브라우저가 9시간 어긋나게 읽음)
                   p.title
            FROM community.comments c
            JOIN community.posts p ON p.id = c.post_id
            WHERE c.created_at > %s
              AND c.is_deleted = false
              AND COALESCE(p.is_deleted, false) = false
              AND (c.post_id = ANY(%s::int[]) OR c.parent_comment_id = ANY(%s::int[])
                   OR c.reply_to_id = ANY(%s::int[]))
              AND NOT (c.id = ANY(%s::int[]))
              AND (%s IS NULL OR c.user_id IS NULL OR c.user_id <> %s)
            ORDER BY c.created_at DESC
            LIMIT %s
        """, (since, list(my_posts), list(my_comments), list(my_comments), list(my_comments), user_id, user_id, NOTI_LIMIT))
        items = []
        for r in cur.fetchall():
            is_reply = r['reply_to_id'] in my_comments or r['parent_comment_id'] in my_comments
            text = re.sub(r'\s+', ' ', r['content'] or '').strip()
            items.append({
                'id': r['id'],
                'post_id': r['post_id'],
                'title': (r['title'] or '')[:40],
                'author': display_author(r['author']),
                'snippet': text[:40] + ('…' if len(text) > 40 else ''),
                'type': 'reply' if is_reply else 'comment',
                'created_at': r['created_at'].isoformat() if r['created_at'] else None,
                '_ts': r['created_at'].timestamp() if r['created_at'] else 0,
            })

        # 내 글이 받은 추천 (글 하나당 1줄로 묶음, 비추천은 알리지 않음)
        # id에 개수를 넣어서 개수가 늘면 다시 '안 읽음'으로 뜨게 함
        if my_posts:
            try:
                cur.execute("""
                    SELECT v.post_id, p.title, COUNT(*) AS n, MAX(v.created_at)::timestamptz AS last_at
                    FROM community.post_votes v
                    JOIN community.posts p ON p.id = v.post_id
                    WHERE v.post_id = ANY(%s::int[])
                      AND v.vote_type = 'like'
                      AND COALESCE(p.is_deleted, false) = false
                    GROUP BY v.post_id, p.title
                    HAVING MAX(v.created_at)::timestamptz > %s
                """, (list(my_posts), since))
                for r in cur.fetchall():
                    items.append({
                        'id': f"like:{r['post_id']}:{r['n']}",
                        'post_id': r['post_id'],
                        'title': (r['title'] or '')[:40],
                        'count': r['n'],
                        'type': 'like',
                        'created_at': r['last_at'].isoformat() if r['last_at'] else None,
                        '_ts': r['last_at'].timestamp() if r['last_at'] else 0,
                    })
            except Exception as e:
                conn.rollback()
                print(f"추천 알림 조회 실패: {e}")

            # 내 스쿼드 글에 달린 평가 (좋아요 / 무난해요 / 보완 필요), 내가 누른 평가는 제외
            try:
                ensure_squad_rate_table(cur)
                my_key = squad_rate_voter_key()
                cur.execute("""
                    SELECT s.post_id, p.title,
                           COUNT(*) FILTER (WHERE s.rating = 1) AS r1,
                           COUNT(*) FILTER (WHERE s.rating = 2) AS r2,
                           COUNT(*) FILTER (WHERE s.rating = 3) AS r3,
                           MAX(s.created_at)::timestamptz AS last_at
                    FROM community.squad_ratings s
                    JOIN community.posts p ON p.id = s.post_id
                    WHERE s.post_id = ANY(%s::int[])
                      AND s.voter_key <> %s
                      AND COALESCE(p.is_deleted, false) = false
                    GROUP BY s.post_id, p.title
                    HAVING MAX(s.created_at)::timestamptz > %s
                """, (list(my_posts), my_key, since))
                for r in cur.fetchall():
                    counts = [r['r1'], r['r2'], r['r3']]
                    items.append({
                        'id': f"rate:{r['post_id']}:{sum(counts)}",
                        'post_id': r['post_id'],
                        'title': (r['title'] or '')[:40],
                        'count': sum(counts),
                        'counts': counts,
                        'labels': SQUAD_RATE_LABELS,
                        'type': 'rate',
                        'created_at': r['last_at'].isoformat() if r['last_at'] else None,
                        '_ts': r['last_at'].timestamp() if r['last_at'] else 0,
                    })
            except Exception as e:
                conn.rollback()
                print(f"스쿼드 평가 알림 조회 실패: {e}")

        items.sort(key=lambda it: it['_ts'], reverse=True)
        items = items[:NOTI_LIMIT]
        for it in items:
            it.pop('_ts', None)
        cur.close()
        return jsonify({'active': True, 'items': items})
    except Exception as e:
        print(f"알림 조회 실패: {e}")
        return jsonify({'active': False, 'items': []})
    finally:
        if conn:
            conn.close()


if __name__ == '__main__':
    app.run(debug=True, port=5000)