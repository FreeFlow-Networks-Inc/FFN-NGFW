#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Coordinated IPv4 Security/NAT provider for an isolated data namespace.

A short kernel lease gates all transit. The session collector renews it only
while the stored generation, interface owners and nftables readback agree.
Management INPUT/OUTPUT and platform LACP owners are not changed.
"""
import argparse
import contextlib
import subprocess
import fcntl
import hashlib
import json
import os
from pathlib import Path
import signal
import sys
import time

import ffn_nat_runtime as nat
from ffn_nat_policy import NatError, compile_policy, digest
from ffn_policy_config import owners, parse
from ffn_policy_plan import compile_policy as security_plan
from ffn_security_nft import render
from ffn_session_events import Journal, EventError, Collector

STATE=Path('/etc/ffn/policy-runtime.json')
HEALTH=Path('/run/ffn-security-health.json')
# The session journal lives in RAM. The collector commits every conntrack batch
# synchronously and the main tick reads the journal before each lease renewal;
# on the PA-5220 with the dataplane rooted over NFS (2026-10-21) NFS writes from
# the dataplane stalled for 20-30 s every few minutes, the collector's heartbeat
# aged past its limit, the gate's 8 s lease expired, and transit closed for as
# long as the stall lasted: 12 outages in 52 minutes. A journal on tmpfs commits
# in milliseconds; a dataplane reboot loses only the recent-events history, which
# the kernel's conntrack would not have survived either.
DATABASE=Path('/run/ffn/security-sessions.db')
GATE='ffn_policy_gate'
HOST_LINKS=Path('/run/ffn-service-routes/status.json')


def host_links(path=HOST_LINKS):
    """The dataplane end of the management plane's service-route link, when the installer has
    published one for this boot: [{'index': ifindex, 'address': source}]. Root-owned evidence only."""
    try:
        st=path.stat()
        if st.st_uid!=0 or st.st_mode & 0o022:return []
        row=json.loads(path.read_text())
        link=row.get('link') or {}
        if row.get('boot_id')!=boot() or type(link.get('index')) is not int or not isinstance(link.get('address'),str):return []
        return [dict(index=link['index'],address=link['address'])]
    except (OSError,ValueError,AttributeError):
        return []
LEASE_SECONDS=8


class RuntimeUpdated(Exception):
    """An installed dependency changed; restart without faulting sessions."""


def code_generation(paths=None):
    if paths is None:
        paths={str(Path(__file__).resolve())}
        paths.update(str(Path(module.__file__).resolve()) for name,module in list(sys.modules.items())
                     if name.startswith('ffn_') and getattr(module,'__file__',None)
                     and module.__file__.endswith('.py'))
    return {path:hashlib.sha256(Path(path).read_bytes()).hexdigest() for path in sorted(paths)}


def check_generation(expected):
    try:current=code_generation(expected)
    except OSError as error:raise RuntimeUpdated('Security runtime dependency was removed') from error
    if current!=expected:raise RuntimeUpdated('Security runtime code changed; collector reload required')


def atomic(path, value):
    path.parent.mkdir(parents=True,exist_ok=True)
    temp=path.with_name(path.name+'.'+str(os.getpid())+'.tmp')
    with temp.open('w') as f:
        os.chmod(temp,0o600);json.dump(value,f);f.flush();os.fsync(f.fileno())
    temp.replace(path)
    fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)


def boot():return Path('/proc/sys/kernel/random/boot_id').read_text().strip()


def kernel_lifetime_changed(old,boot_id):
    """True when the saved Security state was written under another dataplane
    kernel lifetime: this kernel never had its tables, so what validation sees
    is a restore, not a drift. Only an absent table is excused by the callers."""
    return bool(old) and old.get('boot_id')!=boot_id


def saved():
    return json.loads(STATE.read_text()) if STATE.exists() else None


@contextlib.contextmanager
def lock():
    with nat.LOCK.open('a') as f:
        fcntl.flock(f,fcntl.LOCK_EX)
        yield


def gate():
    return ('table inet '+GATE+' {\n'
            ' set live { type nf_proto; flags timeout; timeout '+str(LEASE_SECONDS)+'s; }\n'
            ' chain forward { type filter hook forward priority -270; policy drop;\n'
            '  meta mark set meta mark & 0x7fffffff\n'
            '  meta nfproto @live accept\n }\n}\n')


def close_gate():
    data=json.loads(nat.nft(['-j','list','ruleset']))
    if any(x.get('table',{}).get('name')==GATE and x['table']['family']=='inet' for x in data['nftables']):
        nat.nft(['flush','set','inet',GATE,'live'])
    else:nat.nft(['-f','-'],gate())


def gate_close_problem():
    """Close the transit gate; return None, or why it could not be closed now.

    A stalled or failed nft (at dataplane boot the first exec can take longer
    than its budget on a cold NFS root) is transient: the gate's lease expires
    on its own and the next tick retries. It must never be journaled as a
    fault, which no later collector start could recover from."""
    try:
        with lock():close_gate()
    except (subprocess.TimeoutExpired,subprocess.CalledProcessError,OSError,NatError) as error:
        return 'Policy gate close failed: '+str(error)
    return None


def accounting_problem():
    """Turn on conntrack accounting and events; return None, or why that failed now.

    Both must hold before the collector starts. A sysctl that stalls or fails while
    the dataplane is still booting is retried, for the reason the gate close is."""
    try:
        for key in ('nf_conntrack_acct','nf_conntrack_events'):
            nat.run(['sysctl','-qw','net.netfilter.'+key+'=1'])
    except (subprocess.SubprocessError,OSError,NatError) as error:
        return 'Conntrack accounting unavailable: '+str(error)
    return None


def renew():
    nat.nft(['-f','-'],'flush set inet '+GATE+' live\nadd element inet '+GATE+' live { ipv4 timeout '+str(LEASE_SECONDS)+'s }\n')


def lease_current(events):
    """The collector evidence the lease may follow: ready and reported within the last three seconds."""
    return bool(events.get('ready')) and 0<=time.monotonic()-events.get('monotonic',-1)<=3


def health():
    try:
        st=HEALTH.stat()
        if st.st_uid!=0 or st.st_mode&0o022:raise NatError('Untrusted Security collector health')
        data=json.loads(HEALTH.read_text())
        process=Path('/proc/'+str(data['pid'])+'/stat').read_text().rsplit(') ',1)[1].split()
        if (data['boot_id']!=boot() or not 0<=time.monotonic()-data['monotonic']<=5 or
                process[19]!=data['process_start'] or process[0]=='Z' or not data['collector_ready']):
            raise NatError('Security session collector is not healthy')
        if data.get('code_generation'):
            try:check_generation(data['code_generation'])
            except RuntimeUpdated as error:raise NatError(str(error)) from error
        return data
    except (OSError,KeyError,ValueError,IndexError) as error:
        raise NatError('Security session collector unavailable: '+str(error)) from error


def bindings():
    mapping=nat.bindings()
    links={r['ifname']:r for r in json.loads(nat.run(['ip','-n',nat.NS,'-d','-j','link']))}
    current={}
    for logical,dev in mapping.items():
        row=links.get(dev)
        if row and not row.get('master'):
            current[logical]=dict(device=dev,index=row['ifindex'],alias=row.get('ifalias',''))
    return current,links


def fingerprint(data, tables):
    def clean(value):
        if isinstance(value,dict):return {k:clean(v) for k,v in value.items() if k not in ('handle','packets','bytes','index','expires')}
        if isinstance(value,list):return [clean(v) for v in value]
        return value
    rows=[]
    for item in data['nftables']:
        for kind,row in item.items():
            if not isinstance(row,dict):continue
            key=(row.get('family'),row.get('name') if kind=='table' else row.get('table'))
            if key not in tables:continue
            # Lease element contents change every heartbeat, never the gate.
            if kind=='element' and key==('inet',GATE):continue
            value=clean(row)
            if kind=='set' and key==('inet',GATE):value.pop('elem',None)
            rows.append({kind:value})
    return digest(rows)


def inventory():return json.loads(nat.nft(['-j','list','ruleset']))


def drift(state, reads=3, delay=0.5, read_bindings=None, read_inventory=None, read_boot=None, sleep=time.sleep, read_host_links=None):
    """Why the kernel must be replayed, or None.

    The bindings are derived from the owners' status files and the link
    table, which are evidence an owner may be rewriting at the moment of the
    read. On 2026-10-13 about one read in twenty found an interface missing
    for a fraction of a second, every such read replayed the whole policy,
    and each replay closed transit for three seconds: the internet stutter.
    A boot change counts at once; a bindings or ruleset difference has to be
    seen in `reads` consecutive reads `delay` apart, and the reason is
    returned so the journal says what was replayed and why.
    """
    read_bindings = read_bindings or (lambda: bindings()[0])
    read_inventory = read_inventory or inventory
    read_boot = read_boot or boot
    if state['boot_id'] != read_boot():
        return 'dataplane boot identity changed'
    read_host_links = read_host_links or host_links
    if read_host_links() != state.get('host_links', []):
        return 'service route link changed'
    tables = {tuple(k) for k in state['tables']}
    reason = None
    for attempt in range(reads):
        if attempt:
            sleep(delay)
        current = read_bindings()
        if current != state['bindings']:
            gone = sorted(set(state['bindings']) - set(current))
            new = sorted(set(current) - set(state['bindings']))
            changed = sorted(k for k in set(current) & set(state['bindings']) if current[k] != state['bindings'][k])
            reason = 'interface bindings differ (missing %s, new %s, changed %s)' % (gone, new, changed)
        elif fingerprint(read_inventory(), tables) != state['kernel_digest']:
            reason = 'kernel ruleset differs from the applied generation'
        else:
            return None
    return reason


def table_names(data):
    return {(x['table']['family'],x['table']['name']) for x in data['nftables'] if 'table' in x}


def guard_scripts(links):
    if nat.PLATFORM_BINDINGS.exists():
        try:from ffn_platform_policy_bindings import security_guards
        except ImportError as error:raise NatError('Platform has no commissioned Security guard integration') from error
        return security_guards(links)
    return {}


def ownership(data, guards):
    allowed={'ffn_security',GATE,nat.TABLE,*guards}
    for item in data['nftables']:
        if 'flowtable' in item:raise NatError('A flowtable could bypass Security enforcement')
        row=item.get('chain',{})
        if row.get('hook')=='forward' and row.get('table') not in allowed:
            raise NatError('Another forwarding policy owner exists: '+str(row.get('table')))
        row=item.get('rule',{})
        if row.get('table') not in allowed and any('"'+word+'"' in json.dumps(row) for word in ('label','mark','flow')):
            raise NatError('Another rule owns Security marks or acceleration')


def tokens_for(xml, revision):
    metadata={};tokens={};counter=0
    for scope in owners(parse(xml)):
        report=security_plan(xml,'security',scope)
        if not report['valid']:raise NatError(str(report['blockers']))
        for rule in report['plan']['rules']:
            if rule['action']['type']!='allow':continue
            counter+=1;token=revision*2048+counter
            tokens[(scope,rule['name'])]=token
            metadata[token]=dict(scope=scope,name=rule['name'],revision=revision,logging=rule['action']['logging'])
    if counter>=2047 or not 1<=revision<524287:raise NatError('Security generation capacity exhausted')
    token=revision*2048+2047;tokens[('implicit','intrazone-default')]=token
    metadata[token]=dict(scope='implicit',name='intrazone-default',revision=revision,logging=dict(start=False,end=False))
    return tokens,metadata


def prepare(request, replay=False, *, candidate=False):
    if not isinstance(request,dict) or set(request)!={'revision','xml'} or not isinstance(request['xml'],str):
        raise NatError('Security request requires revision and policy XML')
    old=saved();revision=old['revision'] if old else 0
    if type(request['revision']) is not int or request['revision']!=revision:raise NatError('Security revision changed; refresh before retrying')
    # After a dataplane boot nothing else can bring the policy back: the
    # committed-configuration replay validates through here before its apply
    # restarts the packet owners, and the owners are what the runtime's own
    # replay waits for. A record from another kernel lifetime is restorable.
    restoring=kernel_lifetime_changed(old,boot())
    health()
    current,links=bindings();data=inventory();guards=guard_scripts(links);ownership(data,guards)
    addresses={r['ifname']:r for r in json.loads(nat.run(['ip','-n',nat.NS,'-j','address']))}
    pending=[]
    if candidate and nat.PLATFORM_BINDINGS.exists():
        try:from ffn_platform_policy_bindings import preview
        except ImportError as error:raise NatError('Selected platform candidate-validation helper is missing; update the platform runtime') from error
        current,addresses,pending=preview(request['xml'],current,addresses)
    compiled=compile_policy(request['xml'])
    if not compiled['valid']:raise NatError(str(compiled['blockers']))
    validation_network=({k:v['device'] for k,v in current.items()},addresses) if candidate else None
    old_nat,_,_=nat.prepare(dict(revision=nat.saved()['revision'],plan=compiled['plan']),allow_restore=replay or restoring,
                           validation_network=validation_network)
    same=bool(old and old['xml']==request['xml'])
    generation=revision if same else revision+1
    if same:token_generation=old['token_generation']
    else:
        j=Journal(DATABASE,boot())
        try:token_generation=(j.db.execute('SELECT coalesce(max(token),0) FROM rules').fetchone()[0]//2048)+1
        finally:j.close()
    tokens,metadata=tokens_for(request['xml'],token_generation)
    hosts=host_links()
    security=render(request['xml'],{k:v['index'] for k,v in current.items()},tokens,hosts)
    nat_revision=old_nat['revision'] if old_nat['digest']==digest(compiled['plan']) else old_nat['revision']+1
    nat_script=nat.render(compiled['plan'],{k:v['device'] for k,v in current.items()},addresses,nat_revision)
    scripts={('inet',GATE):gate(),('inet','ffn_security'):security['script'],('ip',nat.TABLE):nat_script}
    scripts.update({('inet',name):script for name,script in guards.items()})
    names=table_names(data)
    if not old and ('inet','ffn_security') in names:raise NatError('Unmanaged Security table requires reconciliation')
    if (old and not replay and not (restoring and ('inet','ffn_security') not in names)
            and fingerprint(data,{tuple(k) for k in old['tables']})!=old['kernel_digest']):
        raise NatError('Security table drift; transit is held closed')
    batch=''.join(('delete table '+family+' '+name+'\n' if (family,name) in names else '')+script
                  for (family,name),script in scripts.items())
    nat.nft(['-c','-f','-'],batch)
    state=dict(version=1,revision=generation,token_generation=token_generation,xml=request['xml'],digest=security['digest'],host_links=hosts,
               bindings=current,tables=list(scripts),scripts=[(list(key),value) for key,value in scripts.items()],
               boot_id=boot(),nat=dict(revision=nat_revision,plan=compiled['plan'],digest=digest(compiled['plan']),script=nat_script))
    if candidate:state['pending_interfaces']=pending
    return old,state,batch,metadata


def apply(request,replay=False):
    old,state,batch,metadata=prepare(request,replay)
    if (old and not replay and old['xml']==state['xml'] and old['bindings']==state['bindings'] and
            old['boot_id']==boot()):
        return dict(applied=True,unchanged=True,revision=old['revision'],digest=old['digest'],forwarding='awaiting-supervisor-lease')
    # The durable metadata precedes the kernel generation. A failed attempt may
    # leave unused metadata, which is harmless; token reuse is rejected.
    j=Journal(DATABASE,boot())
    try:
        if j.fault_reason():raise NatError(j.fault_reason())
        j.register(metadata)
    finally:j.close()
    before=inventory();present=table_names(before)
    durable_before=STATE.read_bytes() if STATE.exists() else None
    rollback_scripts={}
    for family,name in (tuple(t) for t in state['tables']):
        if (family,name)==('inet',GATE):rollback_scripts[(family,name)]=gate()
        elif (family,name) in present:rollback_scripts[(family,name)]=nat.nft(['list','table',family,name])
    close_gate()
    try:
        nat.nft(['-f','-'],batch)
        data=inventory()
        required={tuple(t) for t in state['tables']}
        if not required<=table_names(data):raise NatError('Coordinated policy readback is incomplete')
        state['kernel_digest']=fingerprint(data,required)
        state['nat']['kernel_digest']=nat.kernel_digest(data)
        after,_=bindings()
        if after!=state['bindings']:raise NatError('Interface ownership changed during Security apply')
        atomic(STATE,state)
    except BaseException as error:
        close_gate()
        try:
            present=table_names(inventory())
            rollback=''.join('delete table '+family+' '+name+'\n' for family,name in
                (tuple(t) for t in state['tables']) if (family,name) in present)
            rollback+=''.join(rollback_scripts.values())
            nat.nft(['-f','-'],rollback)
            durable_after=STATE.read_bytes() if STATE.exists() else None
            if durable_after!=durable_before:
                if old is not None:atomic(STATE,old)
                elif STATE.exists():STATE.unlink()
            # The previous policy returns with a CLOSED lease. Only the
            # supervisor can admit traffic after revalidating its owners.
        except Exception as failed:
            journal=Journal(DATABASE,boot())
            try:journal.fault('Policy rollback unconfirmed: '+str(failed))
            finally:journal.close()
            raise NatError('Policy apply failed; rollback unconfirmed: '+str(failed)) from error
        raise
    return dict(applied=True,revision=state['revision'],digest=state['digest'],forwarding='awaiting-supervisor-lease')


def status():
    state=saved();result=dict(available=False,applied=False,revision=state['revision'] if state else 0,provider='linux-stateful-nftables')
    data={'nftables':[]}
    try:
        result['collector']=health();result['available']=True
        if state:
            data=inventory();current,_=bindings()
            result.update(digest=state['digest'],applied=state['boot_id']==boot() and current==state['bindings'] and
                fingerprint(data,{tuple(k) for k in state['tables']})==state['kernel_digest'] and
                result['collector'].get('forwarding_revision')==state['revision'])
    except (NatError,OSError,ValueError) as error:result['error']=str(error)
    result['processing']=dict(acknowledged=result['applied'],execution='dataplane-kernel',
        machine=os.uname().machine,hardware_offload=False)
    if state:
        result['nat']=dict(acknowledged=result['applied'],revision=state['nat']['revision'],
            digest=state['nat']['digest'],usage=nat.rule_usage(state['nat'],data,result['applied']))
    return result


def serve():
    # Enter via `ip netns exec`: subscription belongs to the data namespace.
    if os.stat('/proc/self/ns/net').st_ino!=os.stat('/run/netns/'+nat.NS).st_ino:
        raise NatError('Security collector must run in the isolated data namespace')
    DATABASE.parent.mkdir(parents=True,exist_ok=True)
    os.umask(0o077)
    # Load the selected binding provider before recording the code this process
    # actually uses. A patched file on disk cannot refresh an imported module.
    if nat.PLATFORM_BINDINGS.exists():
        import ffn_platform_policy_bindings
    generation=code_generation()
    j=Journal(DATABASE,boot())
    def stop_transit():
        with lock():close_gate()
    collector=Collector(DATABASE,boot(),stop_transit)
    start=Path('/proc/self/stat').read_text().rsplit(') ',1)[1].split()[19]
    running=True
    def stop(*_):
        nonlocal running
        running=False
    signal.signal(signal.SIGTERM,stop);signal.signal(signal.SIGINT,stop)
    def publish(ready,revision=None,error=None):
        atomic(HEALTH,dict(pid=os.getpid(),process_start=start,boot_id=boot(),monotonic=time.monotonic(),
            collector_ready=ready,forwarding_revision=revision,error=error,events=collector.status(),
            code_generation=generation))
    next_check=0;last_forwarding=None;last_error=None
    try:
        while running:
            problem=gate_close_problem() or accounting_problem()
            if problem is None:break
            publish(False,error=problem);time.sleep(2)
        collector.start()
        while running:
            time.sleep(max(0,min(0.25,next_check-time.monotonic())))
            if time.monotonic()<next_check:continue
            next_check=time.monotonic()+1
            check_generation(generation)
            events=collector.status()
            fault=j.fault_reason() or (events.get('error') or 'Session collector is not current'
                if not events['ready'] or time.monotonic()-events['monotonic']>3 else None)
            if fault:
                problem=gate_close_problem()
                last_forwarding=None
                publish(False,error=problem or fault);continue
            publish(True,last_forwarding,last_error)
            # The lease is the collector's dead-man switch, so it follows the
            # collector's health, not the network lock. The lock is shared with
            # the aggregate, route, fabric and interface owners; on 2026-10-14
            # a tick that waited behind one of them for more than eight seconds
            # let the lease expire and closed transit for one to three seconds
            # with nothing wrong. A generation this loop has already verified
            # is renewed before the wait; a fault, a replay or a changed state
            # still closes the gate on this same tick, below.
            if last_forwarding is not None and lease_current(events):
                try:renew()
                except (NatError,OSError,subprocess.SubprocessError):pass
            try:
                with lock():
                    state=saved()
                    if not state:continue
                    reason=drift(state)
                    if reason:
                        print('policy replay: '+reason,file=sys.stderr,flush=True)
                        close_gate()
                        # Replay only after the compiler and platform have
                        # validated every current owner; never reset LACP.
                        apply(dict(revision=state['revision'],xml=state['xml']),replay=True)
                        state=saved()
                    events=collector.status()
                    if not events['ready'] or time.monotonic()-events['monotonic']>3:
                        raise NatError(events.get('error') or 'Session collector is not current')
                    renew();last_forwarding=state['revision'];last_error=None;publish(True,last_forwarding)
            except (NatError,OSError,ValueError,subprocess.SubprocessError) as error:
                # A command that outlived its budget is as transient as one that
                # failed: close the gate and look again on the next tick. Reaching
                # the handler below made it a journaled fault, which every later
                # start refuses, so one nft slower than its 15 s closed transit
                # until the dataplane was rebooted.
                problem=gate_close_problem()
                last_forwarding=None;last_error=problem or str(error);publish(True,error=last_error)
    except RuntimeUpdated:
        # systemd Restart=on-failure reloads the complete process. The finally
        # block closes transit and stops the event reader, preserving conntrack
        # and its durable journal for normal reconciliation after restart.
        raise SystemExit(75)
    except BaseException as error:
        j.fault(str(error));publish(False,error=str(error));raise
    finally:
        try:
            with lock():close_gate()
            publish(False,error='Collector stopped')
        finally:
            if collector.thread.ident is not None:collector.stop()
            j.close()


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=('status','validate','apply','serve'));a=p.parse_args()
    if a.action=='serve':serve();return
    with lock():
        if a.action=='status':result=status()
        else:
            raw=sys.stdin.buffer.read(262145)
            if len(raw)>262144:raise NatError('Security request exceeds 256 KiB')
            request=json.loads(raw)
            if a.action=='apply':result=apply(request)
            else:
                _,state,_,_=prepare(request,candidate=True)
                result=dict(validated=True,applied=False,digest=state['digest'],revision=request['revision'],
                            pending_interfaces=state['pending_interfaces'],activation_requires_live_bindings=True)
        print(json.dumps(result))


if __name__=='__main__':
    try:main()
    except (NatError,EventError,OSError,ValueError) as error:
        print(json.dumps(dict(error=str(error))));raise SystemExit(2)
