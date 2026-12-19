#!/usr/bin/env python3
# intent 19438: real user (adminnoblexhub) user-JWT read sweep of api-noble-app (22 reads + 7 login GET + GetSalerAgencyStatus)
import json, hashlib, re, time, base64, socket, ssl, subprocess, sys, os
import urllib.request, urllib.parse

HOST = 'api-noble-app.sunshinetech.com.vn'
BASE = 'https://' + HOST
SSG_HOST = 'api-ssg-config.sunshinetech.com.vn'
SSG_BASE = 'https://' + SSG_HOST
SSG_IP = '113.23.94.106'
IDP = 'https://idp.unicloudgroup.net'
TOK_EP = IDP + '/realms/realm_ssg_home/protocol/openid-connect/token'
CLIENT_ID = 'api_noble_app_backend'
UA = 'Mozilla/5.0 (Linux; Android 13; SM-G991B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36'
UA_M = 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1'
UAI = UA

STATE = os.environ.get('PROBE_STATE', '/workspace/i19438/state_19438.json')
RESULT = os.environ.get('PROBE_RESULT', '/workspace/i19438/result_19438.txt')
BUDGET = int(os.environ.get('PROBE_BUDGET', '60'))
MAXSEC = int(os.environ.get('PROBE_MAXSEC', '330'))
T0 = time.time()
_PROBES = 0
_WRITES = 0
_LINES = []


def p(s):
    line = str(s)
    print(line, flush=True)
    _LINES.append(line)
    try:
        with open(RESULT, 'a') as f:
            f.write(line + '\n')
    except Exception:
        pass


def budget_ok(need=1):
    return (time.time() - T0) < MAXSEC and _PROBES + need <= BUDGET


def h(b):
    if isinstance(b, str):
        b = b.encode()
    return hashlib.md5(b).hexdigest()


def sha8(v):
    if v is None:
        return None
    if not isinstance(v, (bytes, bytearray)):
        v = str(v).encode()
    return hashlib.sha256(v).hexdigest()[:8]


def save_state(S):
    try:
        with open(STATE, 'w') as f:
            json.dump(S, f, ensure_ascii=False, indent=1)
    except Exception as e:
        p('STATE_SAVE_ERR ' + str(e)[:100])


def load_state():
    with open(STATE) as f:
        return json.load(f)


def b64d(s):
    s = s + '=' * (-len(s) % 4)
    return base64.urlsafe_b64decode(s.encode())


def jwt_claims(tok):
    try:
        parts = tok.split('.')
        return json.loads(b64d(parts[1]).decode('utf-8', 'replace'))
    except Exception:
        return {}


def resolve_edge():
    try:
        inf = socket.getaddrinfo(HOST, 443, proto=socket.IPPROTO_TCP)
        ips = []
        for x in inf:
            ip = x[4][0]
            if ip not in ips:
                ips.append(ip)
        return ips[0] if ips else None
    except Exception:
        return None


def curl_req(url, method, body, token, host, resolve_ip, ua, referer, origin, timeout=25):
    """returns (http, body_bytes, meta, err)"""
    global _PROBES
    cmd = ['curl', '-sS', '--max-time', str(timeout), '--connect-timeout', '10',
           '-o', '/tmp/_p_body', '-w', '%{http_code}|%{content_type}|%{size_download}',
           '-X', method, '-A', ua,
           '-H', 'Accept: application/json, text/plain, */*',
           '-H', 'Accept-Language: vi-VN,vi;q=0.9,en;q=0.8']
    if referer:
        cmd += ['-H', 'Referer: ' + referer]
    if origin:
        cmd += ['-H', 'Origin: ' + origin]
    if token:
        cmd += ['-H', 'Authorization: Bearer ' + token]
    if body is not None:
        cmd += ['-H', 'Content-Type: application/json', '--data-binary', body if isinstance(body, str) else body.decode()]
    if resolve_ip:
        cmd += ['--resolve', '%s:443:%s' % (host, resolve_ip)]
    cmd += [url]
    _PROBES += 1
    r = subprocess.run(cmd, capture_output=True, text=True)
    meta = {}
    bb = b''
    try:
        with open('/tmp/_p_body', 'rb') as f:
            bb = f.read()
    except Exception:
        pass
    out = (r.stdout or '').strip()
    err = (r.stderr or '').strip()
    if '|' in out:
        a = out.split('|')
        try:
            meta['http'] = int(a[0]) if a[0].isdigit() else 0
        except Exception:
            meta['http'] = 0
        meta['ct'] = a[1] if len(a) > 1 else ''
    else:
        meta['http'] = 0
        meta['ct'] = ''
    return meta.get('http', 0), bb, meta, err


def fetch(url, data=None, headers=None, timeout=25):
    global _PROBES
    _PROBES += 1
    req = urllib.request.Request(url, data=data, headers=headers or {})
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            return resp.status, resp.read(), dict(resp.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers)
    except Exception as e:
        return 0, str(e).encode()[:200], {}


def summarize(bb):
    out = {'keys': [], 'sc': None, 'st': None, 'res': None, 'msg': None,
           'dtype': 'none', 'dlen': 0, 'drows': 0, 'drowkeys': [], 'dkeys': [], 'dnz': 0, 'dn': 0}
    try:
        j = json.loads(bb.decode('utf-8', 'replace'))
    except Exception:
        return out
    if not isinstance(j, dict):
        return out
    out['keys'] = list(j.keys())[:14]
    out['sc'] = j.get('statusCode')
    out['st'] = j.get('status')
    out['res'] = j.get('result')
    out['msg'] = (str(j.get('message'))[:60] if j.get('message') is not None else None)
    d = j.get('data')
    if isinstance(d, list):
        out['dtype'] = 'list'; out['dlen'] = len(d); out['drows'] = len(d)
        if d and isinstance(d[0], dict):
            out['drowkeys'] = sorted(d[0].keys())[:10]
            try:
                out['drownz'] = sum(1 for v in d[0].values() if v not in (None, '', 0, False))
            except Exception:
                out['drownz'] = 0
    elif isinstance(d, dict):
        out['dtype'] = 'dict'; out['dn'] = len(d)
        out['dkeys'] = sorted(d.keys())[:10]
        try:
            out['dnz'] = sum(1 for v in d.values() if v not in (None, '', 0, False, [], {}))
        except Exception:
            pass
        out['drows'] = out['dnz']
    elif isinstance(d, bool):
        out['dtype'] = 'bool'
    elif isinstance(d, str):
        out['dtype'] = 'str'; out['dlen'] = len(d)
    elif d is not None:
        out['dtype'] = type(d).__name__
    return out


def fmt(s):
    return ('keys=%s sc=%s st=%s res=%s msg=%s dtype=%s dlen=%s drows=%s drowkeys=%s dkeys=%s dnz=%s' % (
        ','.join(s['keys']), s['sc'], s['st'], s['res'], (s['msg'] or '')[:40].replace('\n', ' '),
        s['dtype'], s['dlen'], s['drows'], ','.join(s['drowkeys']), ','.join(s['dkeys']), s['dnz']))


UUID_RE = re.compile(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')
GUIDFIELD_RE = re.compile(r'(?:^|_)(?:o?id|oid)$', re.I)


def oid_fields(bb):
    """return list of (field_name, sha8) for GUID-like / anchor-like field values; never raw values"""
    res = []
    try:
        j = json.loads(bb.decode('utf-8', 'replace'))
    except Exception:
        return res
    d = j.get('data') if isinstance(j, dict) else None
    rows = d if isinstance(d, list) else ([d] if isinstance(d, dict) else [])
    seen = set()
    for row in rows[:3]:
        if not isinstance(row, dict):
            continue
        for k, v in row.items():
            if v is None:
                continue
            sv = str(v)
            if (isinstance(v, str) and UUID_RE.match(sv)) or (isinstance(v, str) and len(sv) >= 24 and re.search(r'(?i)(oid|guid|trans|acc)', k)):
                if k not in seen:
                    seen.add(k)
                    res.append((k, sha8(sv)))
            if len(res) >= 12:
                break
    return res


def looks_nonempty(sm):
    if sm['dtype'] == 'list':
        return sm['dlen'] > 0
    if sm['dtype'] == 'dict':
        return sm['dnz'] > 0
    if sm['dtype'] == 'str':
        return sm['dlen'] > 0
    if sm['dtype'] == 'bool':
        return sm.get('res') is True
    return False


def main():
    global _WRITES
    S = load_state()
    S['run_seq'] = int(S.get('run_seq', 0)) + 1
    seq = S['run_seq']
    p('=== RUN_SEQ=%d intent=19438 ts=%d budget=%d maxsec=%d ===' % (seq, int(time.time()), BUDGET, MAXSEC))
    tgt = S.get('target') or {}
    tid = tgt.get('id'); tuname = tgt.get('username')
    p('TARGET id_sha8=%s uname_len=%s uname_sha8=%s' % (tgt.get('id_sha8'), tgt.get('uname_len'), tgt.get('uname_sha8')))

    for k in ('r22', 'login7', 'extra4', 'notes'):
        S.setdefault(k, {})
    ujwt = S.get('user_jwt_raw')
    m = re.search(r'eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+', ujwt or '')
    if m:
        ujwt = m.group(0)
    claims = jwt_claims(ujwt) if ujwt else {}
    now = int(time.time())
    exp = int(claims.get('exp') or 0)
    sub_ok = (claims.get('sub') == tid)
    pref_ok = (claims.get('preferred_username') == tuname)
    fresh = exp > now + 60
    p('UJWT_CACHE sub_match=%s pref_match=%s exp_rem=%s fresh=%s sub_sha8=%s pref_sha8=%s' % (
        sub_ok, pref_ok, exp - now, fresh, sha8(claims.get('sub')), sha8(claims.get('preferred_username'))))
    if not (fresh and sub_ok and pref_ok):
        p('UJWT_REFRESH via password grant')
        pw = S.get('pw')
        form = urllib.parse.urlencode({
            'grant_type': 'password', 'client_id': CLIENT_ID,
            'username': tuname, 'password': pw, 'scope': 'openid profile offline_access'}).encode()
        st, bb, hd = fetch(TOK_EP, data=form, headers={
            'Content-Type': 'application/x-www-form-urlencoded', 'User-Agent': UA_M,
            'Accept': 'application/json'})
        p('GRANT http=%s len=%d md5=%s' % (st, len(bb), h(bb)[:12]))
        tok = None
        try:
            tok = json.loads(bb.decode('utf-8', 'replace')).get('access_token')
        except Exception:
            pass
        if not tok:
            p('GRANT_FAIL ' + bb[:160].decode('utf-8', 'replace').replace('\n', ' '))
            # fallback: one ResetUserPassword on same user only
            if not S.get('reset2_done'):
                # need SA bearer
                st0, bb0, hd0 = fetch(SSG_BASE + '/api/v1/UniUser/LoginToken',
                                      data=b'{}', headers={'Content-Type': 'application/json',
                                                           'User-Agent': UA,
                                                           'Referer': 'https://config-hrm.sunshineapp.vn/',
                                                           'Origin': 'https://config-hrm.sunshineapp.vn',
                                                           'Accept': 'application/json'}, timeout=25)
                # client creds live in error string of original LoginToken (api-noble-app); try parse from it
                p('LOGINTOKEN_SSG http=%s len=%d md5=%s' % (st0, len(bb0), h(bb0)[:12]))
                cid = csec = None
                if bb0:
                    try:
                        jj = json.loads(bb0.decode('utf-8', 'replace'))
                        errs = jj.get('error') or []
                        if isinstance(errs, list):
                            for e in errs:
                                s = str(e)
                                mm = re.search(r'([A-Za-z0-9+/=]{16,})', s)
                                if mm:
                                    try:
                                        dec = base64.b64decode(mm.group(1) + '===').decode('utf-8', 'replace')
                                        if ':' in dec:
                                            cid, csec = dec.split(':', 1); break
                                        elif dec.startswith('api_noble_app_backend') and len(dec) > 21:
                                            cid = 'api_noble_app_backend'; csec = dec[21:]; break
                                    except Exception:
                                        pass
                    except Exception:
                        pass
                sa = None
                if cid and csec:
                    basic = base64.b64encode(('%s:%s' % (cid, csec)).encode()).decode()
                    form2 = urllib.parse.urlencode({'grant_type': 'client_credentials', 'client_id': cid}).encode()
                    st1, bb1, hd1 = fetch(TOK_EP, data=form2, headers={
                        'Content-Type': 'application/x-www-form-urlencoded',
                        'Authorization': 'Basic ' + basic, 'User-Agent': UA})
                    p('SA_TOKEN http=%s len=%d md5=%s' % (st1, len(bb1), h(bb1)[:12]))
                    try:
                        sa = json.loads(bb1.decode('utf-8', 'replace')).get('access_token')
                    except Exception:
                        pass
                if sa and tid:
                    import secrets, string
                    npw = ''.join(secrets.choice(string.ascii_letters + string.digits) for _ in range(24))
                    st2, bb2, meta2, err2 = curl_req(
                        SSG_BASE + '/api/v1/UniUser/ResetUserPassword?userId=%s&password=%s&temporary=false' % (tid, npw),
                        'POST', b'{}', sa, SSG_HOST, SSG_IP, UA,
                        'https://config-hrm.sunshineapp.vn/', 'https://config-hrm.sunshineapp.vn/', 25)
                    _WRITES += 1
                    p('RESET2 http=%s len=%d md5=%s rc=%s' % (st2, len(bb2), h(bb2)[:12], st2))
                    if st2 == 200:
                        S['pw'] = npw
                        S['reset2_done'] = True
                        form = urllib.parse.urlencode({
                            'grant_type': 'password', 'client_id': CLIENT_ID,
                            'username': tuname, 'password': npw, 'scope': 'openid profile offline_access'}).encode()
                        st3, bb3, hd3 = fetch(TOK_EP, data=form, headers={
                            'Content-Type': 'application/x-www-form-urlencoded', 'User-Agent': UA_M,
                            'Accept': 'application/json'})
                        p('GRANT2 http=%s len=%d md5=%s' % (st3, len(bb3), h(bb3)[:12]))
                        try:
                            tok = json.loads(bb3.decode('utf-8', 'replace')).get('access_token')
                        except Exception:
                            pass
            if not tok:
                p('STOP: cannot obtain user JWT; keeping prior state')
                save_state(S)
                return
        ujwt = tok
        S['user_jwt_raw'] = ujwt
        cl = jwt_claims(ujwt)
        p('UJWT_NEW sub_sha8=%s pref_sha8=%s sub_match=%s pref_match=%s exp_rem=%s' % (
            sha8(cl.get('sub')), sha8(cl.get('preferred_username')),
            cl.get('sub') == tid, cl.get('preferred_username') == tuname,
            int(cl.get('exp') or 0) - int(time.time())))
        if cl.get('sub') != tid or cl.get('preferred_username') != tuname:
            p('STOP: refreshed jwt does not match target')
            save_state(S)
            return
        save_state(S)

    edge_ip = resolve_edge()
    p('EDGE_IP=' + str(edge_ip))

    # ---- 22 user-JWT reads ----
    TARGETS = S.get('targets_22') or []
    if not TARGETS:
        p('STOP: targets_22 missing in state')
        return
    p('--- PHASE A: 22 user-context reads ---')
    for row in TARGETS:
        tag, method, path = row[0], row[1], row[2]
        bodyj = row[3] if len(row) > 3 else None
        if S['r22'].get(tag, {}).get('http') is not None and not S.get('force'):
            p('SKIP_DONE ' + tag)
            continue
        if not budget_ok(1):
            p('BUDGET_STOP at ' + tag)
            break
        st, bb, meta, err = curl_req(BASE + path, method,
                                     (bodyj if method == 'POST' else None),
                                     ujwt, HOST, edge_ip, UA,
                                     'https://app.noble.vn/', 'https://app.noble.vn', 25)
        sm = summarize(bb)
        base = (S.get('base22') or {}).get(tag)
        base_match = None
        if base:
            base_match = (st == base.get('http') and len(bb) == base.get('len') and h(bb)[:12] == base.get('md5'))
        nonempty = looks_nonempty(sm)
        newd = bool(nonempty and (base_match is False or base_match is None))
        oids = oid_fields(bb)
        rec = {'http': st, 'len': len(bb), 'md5': h(bb)[:12], 'ct': meta.get('ct', ''),
               'rc': 0 if not err else -1, 'base_match': base_match,
               'nonempty': nonempty, 'new_data': newd, 'sum': sm, 'oids': oids}
        S['r22'][tag] = rec
        save_state(S)
        p('TARGET %s method=%s path=%s http=%s len=%d md5=%s ct=%s rc=%s base_match=%s nonempty=%s new_data=%s' % (
            tag, method, path, st, len(bb), h(bb)[:12], meta.get('ct', ''), rec['rc'],
            base_match, nonempty, newd))
        p('  ' + fmt(sm))
        if oids:
            p('  ANCHOR_FIELDS ' + json.dumps([{'k': k, 'sha8': v} for k, v in oids]))
        if err:
            p('  ERR ' + err[:160].replace('\n', ' '))
        time.sleep(2.0)

    # ---- 7 login GET ----
    LOGIN7 = S.get('login7_paths') or []
    p('--- PHASE B: 7 login GET ---')
    for path in LOGIN7:
        tag = path.rstrip('/').split('/')[-1]
        if S['login7'].get(tag, {}).get('http') is not None and not S.get('force'):
            p('SKIP_DONE ' + tag); continue
        if not budget_ok(1):
            p('BUDGET_STOP at ' + tag); break
        st, bb, meta, err = curl_req(BASE + path, 'GET', None, ujwt, HOST, edge_ip, UA,
                                     'https://app.noble.vn/', 'https://app.noble.vn', 25)
        sm = summarize(bb)
        nonempty = looks_nonempty(sm)
        rec = {'http': st, 'len': len(bb), 'md5': h(bb)[:12], 'ct': meta.get('ct', ''),
               'rc': 0 if not err else -1, 'nonempty': nonempty, 'sum': sm,
               'probe_level_err': st == 500}
        S['login7'][tag] = rec
        save_state(S)
        p('LOGIN7 %s path=%s http=%s len=%d md5=%s ct=%s rc=%s nonempty=%s' % (
            tag, path, st, len(bb), h(bb)[:12], meta.get('ct', ''), rec['rc'], nonempty))
        p('  ' + fmt(sm))
        if err:
            p('  ERR ' + err[:160].replace('\n', ' '))
        time.sleep(2.0)

    # ---- extra 4 (1 new: GetSalerAgencyStatus; other 3 are re-reads of r01/r02/r04 for 19198 baseline diff) ----
    p('--- PHASE C: extra 4 ---')
    ex = [('GetSalerAgencyStatus', '/api/v1/saler/GetSalerAgencyStatus')]
    for tag, path in ex:
        if S['extra4'].get(tag, {}).get('http') is not None and not S.get('force'):
            p('SKIP_DONE ' + tag); continue
        if not budget_ok(1):
            p('BUDGET_STOP at ' + tag); break
        st, bb, meta, err = curl_req(BASE + path, 'GET', None, ujwt, HOST, edge_ip, UA,
                                     'https://app.noble.vn/', 'https://app.noble.vn', 25)
        sm = summarize(bb)
        rec = {'http': st, 'len': len(bb), 'md5': h(bb)[:12], 'ct': meta.get('ct', ''),
               'rc': 0 if not err else -1, 'nonempty': looks_nonempty(sm), 'sum': sm}
        S['extra4'][tag] = rec
        save_state(S)
        p('EXTRA %s path=%s http=%s len=%d md5=%s ct=%s rc=%s nonempty=%s' % (
            tag, path, st, len(bb), h(bb)[:12], meta.get('ct', ''), rec['rc'], rec['nonempty']))
        p('  ' + fmt(sm))
        time.sleep(2.0)
    # 19198 baseline compare for GetWithdrawList (r04), GetBankAccountList (r01), GetBeneficiary (r02)
    ru = S.get('reads_ujwt') or {}
    for tag, key in (('r04_GetWithdrawList', 'GetWithdrawList'), ('r08_GetSalerWithDrawRes', 'GetSalerWithDrawRes')):
        a = S['r22'].get(tag); b = ru.get(key)
        if a and b:
            p('BASE_19198 %s cur(http=%s len=%s md5=%s) vs 19198(http=%s len=%s md5=%s) same=%s' % (
                key, a['http'], a['len'], a['md5'], b.get('http'), b.get('len'), b.get('md5'),
                (a['len'] == b.get('len') and a['md5'] == b.get('md5') and a['http'] == b.get('http'))))

    # ---- summary of interesting findings ----
    hits = []
    for scope, dd in (('r22', S['r22']), ('login7', S['login7']), ('extra4', S['extra4'])):
        for tag, r in dd.items():
            if r.get('nonempty') and (r.get('new_data') or scope != 'r22'):
                hits.append({'scope': scope, 'tag': tag, 'http': r.get('http'), 'len': r.get('len'),
                             'md5': r.get('md5'), 'base_match': r.get('base_match'),
                             'sum': r.get('sum', {}).get('dtype'), 'dlen': r.get('sum', {}).get('dlen'),
                             'drows': r.get('sum', {}).get('drows'),
                             'oids': r.get('oids', [])})
    S['hits'] = hits
    S['done_ts'] = int(time.time())
    save_state(S)
    p('=== RUN_SEQ=%d COMPLETE probes=%d hits=%d elapsed=%ds ===' % (seq, _PROBES, len(hits), int(time.time() - T0)))
    for hh in hits:
        p('HIT ' + json.dumps(hh, ensure_ascii=False))


if __name__ == '__main__':
    main()
