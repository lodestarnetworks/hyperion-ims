"""Exercise the generated sample offline, using a new, disposable browser profile."""
import argparse
import base64
import hashlib
import html
import os
from pathlib import Path
import re
import resource
import shutil
import subprocess
import tempfile


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(text):
    return "sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()


CHECK = r"""
(async () => {
  const inspect = (ok, label) => { if (!ok) throw Error(menu.value + '-' + label); };
  const settle = () => new Promise(done => setTimeout(done, 1));
  await settle();
  inspect(lookups===1 && menu.value==='usage', 'initial');
  const expectedCases = ['usage','policy','grant','cutoff','unanswered','rejected','refused','unavailable',
                         'gaps','one','partial','counts','empty','quiet','carrier'];
  inspect(menu.options.length===15 && [...menu.options].every((o,i)=>o.value===expectedCases[i]), 'picker');
  inspect(document.querySelector('.lab-caption').innerText.includes('No request reaches the network.'),'offline-notice');
  const seen = new Set();
  for (const [key] of examples) {
    const expected = lookups+1;
    menu.value=key;
    menu.dispatchEvent(new Event('change'));
    await settle();
    inspect(lookups===expected, 'mock-call-count');
    inspect(telephone.readOnly && !telephone.name && telephone.value===sampleNumber(), 'read-only');
    inspect(/^\+44 7700 9001\d\d$/.test(telephone.value) && !seen.has(telephone.value), 'fictional');
    seen.add(telephone.value);
    inspect(document.getElementById('lab-note').textContent===examples[menu.selectedIndex][2], 'note');
    inspect(page.querySelector('#ops-help').textContent.includes('Lookup complete'), 'complete');
    inspect(!page.querySelector('a,iframe,img,[role=alert]'), 'read-access');
    const detail = [...page.querySelectorAll('details')];
    const rows=[...page.querySelectorAll('.ops-continuity .ops-compare tbody tr')];
    const advice=[...page.querySelectorAll('.ops-continuity .ops-checks p,.ops-continuity .ops-next')].map(x=>x.textContent);
    const text=page.innerText;
    inspect(!/\b(?:undefined|NaN|Infinity|null)\b|Something went wrong/i.test(text),'broken-content');
    inspect(!!page.querySelector('.ops-registration') && text.includes('Registered'), 'registration');
    const servicesPanel=page.querySelector('section.ops-services[aria-label="Policy and charging by leg"]');
    const label=e=>e.innerText.replace(/\s+/g,' ').trim();
    if (expectedCases.indexOf(key)<8) {
      inspect(!!servicesPanel && servicesPanel.clientWidth>0, 'service-panel');
      const serviceTable=servicesPanel.querySelector('table[aria-label="Service evidence by call leg"]');
      inspect(!!serviceTable && serviceTable.querySelectorAll('th[scope=col]').length===3, 'service-headers');
      const legs=[...serviceTable.querySelectorAll('tbody tr')];
      inspect(legs.length===(key==='policy'?1:2) && legs.every((r,i)=>r.cells.length===3 &&
              r.cells[0].scope==='row' && label(r.cells[0]).includes(['Leg 1 edge-west','Leg 2 core-west'][i])),'service-legs');
      const policy=legs[0].cells;
      inspect(label(policy[1])===({policy:'Policy Rejected',rejected:'No record'}[key]||'Policy Authorised'),'policy-start');
      const later=['usage','cutoff','rejected'].includes(key)?'Policy update Release recorded':
                  key==='unanswered'?'Policy update Pending at close':'No record';
      inspect(label(policy[2])===later,'policy-end');
      inspect(servicesPanel.innerText.includes('radio bearer') && servicesPanel.innerText.includes('bandwidth'),'bearer-limits');
      if (key!=='policy') {
        const credit=legs[1].cells;
        inspect(label(credit[1])===({refused:'Credit Refused',unavailable:'Credit Unavailable'}[key]||'Credit Granted'),'initial-credit');
        const outcomes={usage:'Final usage Acknowledged Earlier usage Unconfirmed at close',
          cutoff:'Credit Cut off Final usage Acknowledged',unanswered:'Final usage Unanswered',rejected:'Final usage Rejected'};
        inspect(label(credit[2])===(outcomes[key]||'No record'),'final-usage');
        inspect(servicesPanel.innerText.includes('Charging check'),'charging-check');
        if (['usage','grant','cutoff','unanswered','rejected'].includes(key))
          inspect(servicesPanel.innerText.includes('billed amount'),'bill-limits');
      }
      inspect(!/settled|successfully billed|reservation ended|still waiting/i.test(text),'overclaim');
    } else {
      inspect(!servicesPanel && !text.includes('Policy and charging by leg') && !text.includes('Final usage'),'legacy');
    }
    if (['empty','carrier','policy','refused','unavailable'].includes(key)) {
      inspect(rows.length===0 && advice.length===0 && detail.length===0,'no-invented-data');
      inspect(text.includes('No reliable packet counts'),'missing-counts');
    } else {
      inspect(rows.length===3 && (advice.length===2 || advice.length===1 && advice[0].includes('Both directions')),'comparison');
      inspect(rows.every((r,i)=>r.cells.length===3 && r.cells[0].textContent.includes('Leg '+[1,2,4][i])),'order');
    }
    switch (key) {
      case 'usage':
        inspect(text.includes('4 of 5 servers') && servicesPanel.innerText.includes('Some servers did not answer') &&
                servicesPanel.innerText.includes('Taken over') && servicesPanel.innerText.includes('final report only') &&
                servicesPanel.innerText.includes('Reconcile earlier usage'),'unresolved-usage');
        break;
      case 'grant':
        inspect(text.includes('answered') && !text.includes('Final usage') && !text.includes('Cut off'),'grant-only');
        break;
      case 'cutoff':
        inspect(text.includes('Charging control ended an answered call.') && text.includes('failed renewal'),'credit-exhausted');
        break;
      case 'unanswered':
        inspect(text.includes('Pending at close') && !text.includes('delayed response'),'policy-history');
        break;
      case 'rejected':
        inspect(!text.includes('Authorised') && text.includes('Check the policy decision at setup.'),'release-only');
        break;
      case 'policy':
        inspect(text.includes('SIP 488') && text.includes('voice reservation was also refused') &&
                !servicesPanel.innerText.includes('Charging check'),'policy-refusal');
        break;
      case 'refused':
        inspect(text.includes('SIP 402') && text.includes('declined the credit request'),'credit-refusal');
        break;
      case 'unavailable':
        inspect(text.includes('SIP 503') && text.includes('charging service was unavailable at setup') &&
                !text.includes('Check the outbound route'),'charging-failure');
        break;
      case 'gaps':
        inspect(rows[0].cells[2].innerText.includes('146.25 ms') &&
                rows[0].cells[2].innerText.includes('7 missing') &&
                rows[2].cells[1].innerText.includes('241.125 ms') &&
                rows[2].cells[1].innerText.includes('11 missing'), 'direction');
        inspect(advice[0].includes('leg 4') && advice[1].includes('leg 1'), 'advice');
        break;
      case 'one':
        inspect(text.includes('One direction only') && rows[0].cells[2].textContent==='0 packets'
                && !rows[0].cells[2].textContent.includes('gap') && advice[1].includes('2 legs'),'one-way');
        break;
      case 'partial':
        inspect(text.includes('Incomplete') && text.includes('Taken over') && text.includes('4 of 5 servers')
                && text.includes('Some servers did not answer') && rows[2].cells[1].textContent==='Unknown'
                && rows[2].cells[2].textContent==='Unknown' && detail.length===2,'partial');
        break;
      case 'counts':
        inspect(advice.every(s=>s.includes('Packet counts only')) && rows.every(r=>r.innerText.includes('Gap unknown')
                && r.innerText.includes('Loss unknown')) && !/\b\d+ missing\b/.test(text),'absent-samples');
        break;
      case 'quiet':
        inspect(rows.every(r=>r.cells[1].textContent==='0 packets' && r.cells[2].textContent==='0 packets') &&
                advice.every(s=>s.includes('No packets seen')), 'measured-zero');
        break;
      case 'carrier':
        inspect(text.includes('SIP 503') && text.includes('Check the outbound route'), 'carrier');
        break;
    }
    for (const opened of [false,true]) {
      for(const el of detail) if(el.open!==opened) el.querySelector('summary').click();
      inspect(detail.every(el=>el.open===opened),'expand');
      inspect(document.documentElement.scrollWidth <= innerWidth+1, 'viewport');
      for(const el of page.querySelectorAll('.ops-compare th,.ops-compare td,.ops-checks p,.ops-counts div')){
        if(el.clientWidth>0)inspect(el.scrollWidth<=el.clientWidth+1,'cell-overflow');
      }
    }
    form.querySelector('button[type=button]').click();
    inspect(!telephone.value && !page.querySelector('.ops-registration,.ops-services,.ops-continuity') && lookups===expected,'clear');
    form.querySelector('button[type=submit]').click();
    await settle();
    inspect(lookups===expected+1 && page.querySelector('.ops-registration') && telephone.value===sampleNumber(),'reload');
    inspect(page.innerText===text,'same-evidence');
    inspect(!location.hash && !location.search && !history.state,'address');
  }
  inspect(performance.getEntriesByType('resource').length===0 && !window.cspProblem, 'network');
  document.body.dataset.width=String(window.innerWidth);
  document.body.dataset.checks=String(examples.length);
})().catch(e=>{document.body.dataset.failure=e.message});
"""


def active_copy(source):
    require("connect-src 'none'" in source and "form-action 'none'" in source and "default-src 'none'" in source, "missing CSP")
    require(not re.search(r"<(?:script|link|img|form)\b[^>]*\b(?:src|href|action)\s*=",source,re.I),"external element")
    styles=re.findall(r"<style>(.*?)</style>",source,re.S)
    require(len(styles)==1 and digest(styles[0]) in source,"unverified styles")
    sections=re.findall(r"<script>(.*?)</script>",source,re.S)
    require(len(sections)==1 and digest(sections[0]) in source,"unverified script")
    script=sections[0]
    require(script.endswith("\n})();"),"unexpected wrapper")
    trial="window.addEventListener('securitypolicyviolation',()=>{window.cspProblem=true});\n"+script[:-6]+CHECK+"\n})();"
    return source.replace(digest(script),digest(trial)).replace(script,trial)


def exact_viewport(instrumented, width):
    # Some headless desktop builds silently enforce a 500px minimum. A
    # same-document frame provides a real layout viewport at the chosen width.
    # Read it back inside the tested page and fail if it differs.
    policy = re.search(r'Content-Security-Policy" content="([^"]+)"', instrumented)[1]
    observer = """const frame = document.querySelector('iframe');
function report() {
  const child = frame.contentDocument?.body?.dataset;
  if (child?.failure || child?.checks) Object.assign(document.body.dataset, child);
  else setTimeout(report, 25);
}
report();"""
    policy = policy.replace("script-src ", f"frame-src 'self' about:; script-src '{digest(observer)}' ")
    return f"""<!doctype html><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{policy}">
<body><iframe width="{width}" height="1080" srcdoc="{html.escape(instrumented, quote=True)}"></iframe>
<script>{observer}</script></body>"""


def run(args):
    path=args.preview.resolve()
    source=path.read_text(encoding='utf-8')
    instrumented=active_copy(source)
    browser=shutil.which("google-chrome") or shutil.which("chromium")
    require(browser,"Headless Chrome or Chromium is required")
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    with tempfile.TemporaryDirectory(dir=args.scratch.resolve(),prefix="lookup-") as folder:
        d=Path(folder)
        # A short relative temporary directory avoids Chromium's Unix socket
        # length limit in a long checkout. Keep the profile out of the kit.
        env=dict(os.environ,HOME=folder,TMPDIR=".",XDG_CONFIG_HOME=str(d/"config"),XDG_CACHE_HOME=str(d/"cache"))
        def chrome(*flags):
            return subprocess.run([browser,'--headless','--disable-background-networking','--disable-extensions',
                                   '--disable-sync','--disable-component-update','--disable-default-apps',
                                   '--host-resolver-rules=MAP * ~NOTFOUND','--no-first-run','--no-default-browser-check','--user-data-dir='+str(d/'profile'),
                                   *flags],cwd=d,env=env,check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                                  timeout=35,text=True).stdout
        check=d/'test.html'
        print(chrome('--version').strip())
        preview=chrome('--dump-dom',path.as_uri())
        require('<h1>Number lookup</h1>' in preview and 'aria-label="Audio continuity"' in preview and
                'aria-label="Policy and charging by leg"' in preview and 'Unconfirmed at close' in preview,
                "lookup failed in original")
        print("Original HTML loaded with policy, credit, usage and audio comparisons")
        for width in [1280, 768, 390, 320]:
            check.write_text(exact_viewport(instrumented,width),encoding='utf-8')
            dom=chrome('--window-size=1360,1160','--virtual-time-budget=2400','--dump-dom',check.as_uri())
            body=re.search('<body[^>]*>',dom)[0]
            require('data-checks="15"' in body and f'data-width="{width}"' in body, f'{width}px {body}')
            print(f'{width}px passed 8 service and 7 legacy cases, expandable details, clear and resubmit. No external requests.')
        if args.screenshots:
            target=args.screenshots.resolve()
            target.mkdir(parents=True,exist_ok=True)
            for width,height in [(1280,1620),(390,2700)]:
                chrome(f'--window-size={width},{height}','--screenshot='+str(target/f'lookup-{width}.png'), path.as_uri())


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("preview",type=Path)
    p.add_argument("--screenshots",type=Path)
    p.add_argument("--scratch",type=Path,default=Path.cwd())
    run(p.parse_args())
