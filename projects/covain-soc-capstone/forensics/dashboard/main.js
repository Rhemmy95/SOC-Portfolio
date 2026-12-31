'use strict';
const $ = s => document.querySelector(s),
  e = v => String(v ?? '').replace(/[&<>"']/g, c => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;'
  } [c]));
const paths = {
  overview: 'M3 3h7v8H3z M14 3h7v5h-7z M3 15h7v6H3z M14 12h7v9h-7z',
  endpoints: 'M3 4h18v13H3z M8 21h8 M12 17v4',
  detections: 'M12 3 1.8 20.5h20.4Z M12 9v4m0 3v.3',
  processes: 'M2 12h5l3-9 4 18 3-9h5',
  files: 'M5 3h9l5 5v13H5z M14 3v6h5 M9 13h6m-6 4h4',
  forensics: 'M16 16l5 5 M18 10a8 8 0 1 1-16 0 8 8 0 1 1 16 0 M7 10a3 3 0 0 1 3-3',
  cases: 'M3 5h7l2 3h9v12H3z M3 11h18',
  response: 'M12 2 4 5v6q0 7 8 11 8-4 8-11V5Z M8 12l3 3 5-6',
  out: 'M14 3h7v7 M21 3 10 14 M10 5H4v15h15v-6',
  arrow: 'M4 12h16m-6-6 6 6-6 6',
  chev: 'M9 6l6 6-6 6',
  refresh: 'M20 11A8 8 0 1 0 18 18 M20 4v7h-7',
  lock: 'M5 10h14v11H5z M8 10V7a4 4 0 1 1 8 0v3 M12 14v3',
  menu: 'M3 6h18M3 12h18M3 18h18',
  close: 'M5 5l14 14M19 5 5 19',
  team: 'M3 21v-2a5 5 0 0 1 5-5h3a5 5 0 0 1 5 5v2 M14 7a4 4 0 1 1-8 0 4 4 0 1 1 8 0 M17 4a4 4 0 0 1 0 7m1 4q3 1 3 6',
  copy: 'M8 8h13v13H8z M4 16H3V3h13v1'
};
const ic = k => `<svg class="ic" aria-hidden="true" viewBox="0 0 24 24"><path d="${paths[k]}"/></svg>`;
const pages = {
  overview: 'Overview',
  endpoints: 'Endpoints',
  detections: 'Detections',
  processes: 'Processes',
  files: 'File integrity',
  forensics: 'Forensics',
  cases: 'IRIS cases',
  response: 'Response'
};
const sev = ['Critical', 'High', 'Medium', 'Low', 'Info', 'Unspecified'],
  colors = ['#98386d', '#dc5260', '#eba440', '#17ae9e', '#5483df', '#94a3b8'];
const WZ = 'https://wazuh.example.invalid/',
  VR = 'https://forensics.example.invalid/auth/oidc/login',
  AUTO = 'https://automation.example.invalid/';
const drawer = $('#drawer'),
  main = $('#main');
const fmt = (t, opt) => t ? new Date(t * 1000).toLocaleString('en-GB', {
  timeZone: 'Africa/Lagos',
  ...opt
}) : 'Unavailable';
const date = t => fmt(t, {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hourCycle: 'h23'
  }),
  short = t => fmt(t, {
    day: 'numeric',
    month: 'short',
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23'
  }),
  day = t => fmt(t, {
    day: 'numeric',
    month: 'short'
  });
const key = t => new Date((t + 3600) * 1000).toISOString().slice(0, 10);
const link = (url, name, primary = false) => `<a class="btn ${primary?'primary':''}" href="${e(url)}" rel="noopener noreferrer" target="_blank">${e(name)}${ic('out')}</a>`;
const go = (p, n) => `<a class="text" href="#${p}">${e(n)} ${ic('arrow')}</a>`;
const chip = s => `<span class="chip ${e(s)}">${e(s)}</span>`;
const test = a => a.test ? '<span class="chip test">Test</span>' : '';
const meta = obj => `<dl class="meta">${Object.entries(obj).map(([k,v])=>`<dt>${e(k)}</dt><dd>${e(v??'Unavailable')}</dd>`).join('')}</dl>`;
const empty = t => `<p class="empty">${e(t)}</p>`;
const wrap = (x, cls = '') => `<section class="panel pad ${cls}">${x}</section>`;
const table = (heads, rows) => rows ? `<div class="tablebox"><table><thead><tr>${heads.map(h=>`<th>${e(h)}</th>`).join('')}</tr></thead><tbody>${rows}</tbody></table></div>` : empty('No matching records in this view.');
let data, teams, alerts, flows, cases, procs, page = 'overview',
  selected = '',
  now, filter = {},
  timer;
$('#menu').innerHTML = ic('menu');
$('#refresh').innerHTML = ic('refresh');
$('#portal').innerHTML = ic('out') + ' Authentik portal';
$('.lock').insertAdjacentHTML('afterbegin', ic('lock'));
$('#nav').innerHTML = Object.entries(pages).map(([k, v]) => (k === 'overview' ? '<small>Monitor</small>' : k === 'processes' ? '<small>Investigate</small>' : k === 'cases' ? '<small>Coordinate</small>' : '') + `<a href="#${k}">${ic(k)}${v}</a>`).join('');

function menu(open) {
  document.body.classList.toggle('open', open);
  $('#menu').setAttribute('aria-expanded', String(open))
}
$('#menu').onclick = () => menu(!document.body.classList.contains('open'));
$('#stage').addEventListener('click', ev => {
  if (document.body.classList.contains('open') && !ev.target.closest('#menu')) menu(false)
});
$('#nav').onclick = () => menu(false);

function notify(msg) {
  $('#toast').innerText = msg;
  clearTimeout(timer);
  timer = setTimeout(() => $('#toast').innerText = '', 3000)
}

function feed() {
  teams = data.teams.filter(t => !selected || t.group === selected);
  const groupRows = k => teams.flatMap(t => (k === 'processes' ? t.inventory?.processes || [] : t[k]).map(x => ({
    ...x,
    t
  })));
  alerts = groupRows('alerts').sort((a, b) => b.at - a.at || b.id - a.id);
  flows = groupRows('flows');
  cases = groupRows('cases');
  procs = groupRows('processes');
}

function top(title, desc, buttons = '') {
  const t = Math.min(...teams.flatMap(x => [x.inventoryAt, x.alertsAt]));
  const stale = now - t > 900;
  return `<div class="heading"><div><h1>${e(title)}</h1><div class="sub">${e(desc)}</div></div>${buttons||`<span class="stamp"><span class="dot ${stale?'warn':''}"></span>${t?'Updated '+short(t)+' WAT':'Awaiting data'}</span>`}</div>` +
    (stale ? '<div class="warning">Some sources are over 15 minutes old or unavailable. Check the timestamps before drawing conclusions.</div>' : '') +
    (teams.some(x => x.limited) ? '<div class="warning">This snapshot shows a subset of the IRIS history. Open IRIS for the complete record.</div>' : '');
}

function metric(k, name, value, detail, icon, c = '') {
  return `<a class="panel metric" href="#${k}"><div class="row">${e(name)}<span class="box ${c}">${ic(icon)}</span></div><strong>${e(value)}</strong><small>${e(detail)}</small></a>`;
}

function activity() {
  const days = Array.from({
    length: 7
  }, (_, i) => now - (6 - i) * 86400);
  const counts = days.map(d => alerts.filter(a => key(d) === key(a.at)).length),
    step = Math.max(1, Math.ceil(Math.max(...counts) / 4));
  const pt = counts.map((v, i) => [46 + i * 78, 164 - 140 * v / (step * 4)]);
  const line = 'M' + pt.map(p => p.join(',')).join(' L');
  return `<section class="panel"><div class="cardhead"><div><h2>Detection activity</h2><p class="small">Wazuh alerts in IRIS</p></div><span class="tag">Last 7 days</span></div>
 <svg class="chart" viewBox="0 0 554 202" role="group" aria-label="Daily alerts, West Africa Time"><defs><linearGradient id="area" x1="0" y1="0" x2="0" y2="1"><stop stop-color="#1cb8a7" stop-opacity=".25"/><stop offset="1" stop-color="#1cb8a7" stop-opacity=".02"/></linearGradient></defs>
 ${[0,1,2,3,4].map(i=>`<path d="M40 ${164-i*35}H529" stroke="#e5ebf0" stroke-dasharray="4 3"/><text x="27" y="${168-i*35}" text-anchor="end">${step*i}</text>`).join('')}
 <path d="${line} V164 H46 Z" fill="url(#area)"/><path d="${line}" fill="none" stroke="#0a9f91" stroke-width="3" stroke-linejoin="round"/>
 ${pt.map(([x,y],i)=>`<g class="col" tabindex="0" role="button" aria-label="${day(days[i])}, ${counts[i]} alerts" data-go="detections?day=${key(days[i])}"><title>${day(days[i])} · ${counts[i]} detections</title><rect x="${x-30}" y="0" width="60" height="190" fill="transparent"/><circle cx="${x}" cy="${y}" r="4.5" fill="#fff" stroke="#0a9f91" stroke-width="2.5"/><text x="${x}" y="190" text-anchor="middle">${day(days[i])}</text><text x="${x}" y="${y-11}" font-weight="600" text-anchor="middle">${counts[i]}</text></g>`).join('')}</svg></section>`;
}

function donut() {
  let offset = 0,
    segments = '',
    legend = '';
  sev.forEach((s, i) => {
    const n = alerts.filter(a => a.severity === s).length,
      f = n * 100 / (alerts.length || 1);
    if (!n && i === 5) return;
    if (n) segments += `<circle cx="80" cy="80" r="62" fill="none" stroke="${colors[i]}" stroke-width="16" pathLength="100" stroke-dasharray="${Math.max(f-.38,f*.85)} 100" stroke-dashoffset="-${offset}" transform="rotate(-90,80,80)"/>`;
    offset += f;
    legend += `<button data-go="detections?sev=${s}"><div><span><i class="dot ${s}"></i>${s}</span><b>${n}</b></div></button>`;
  });
  return `<section class="panel"><div class="cardhead"><h2>Severity breakdown</h2><span class="tag">All records</span></div><div class="mix"><svg class="ring" viewBox="0 0 160 160" aria-hidden="true"><circle cx="80" cy="80" r="62" fill="none" stroke="#eff3f6" stroke-width="16"/>${segments}<text x="80" y="81" font-size="31" font-weight="650" text-anchor="middle" fill="#142b42">${alerts.length}</text><text x="80" y="100" font-size="12" text-anchor="middle" fill="#64778b">Alerts</text></svg><div class="legend">${legend}</div></div></section>`;
}

function alertTable(items, file = false) {
  return table(['Detection', 'Severity', file ? 'File' : 'Endpoint', 'IRIS ID', 'Time (WAT)', ''], items.map(a => `<tr data-alert="${a.id}"><td><button data-alert="${a.id}">${e(a.title)}</button>${test(a)}<small>Rule ${e(a.rule||'unknown')}${a.cases.length?' · Case #'+a.cases.join(', #'):''}</small></td><td>${chip(a.severity)}</td><td>${e(file?(a.file||'Withheld'):a.t.host)}</td><td>#${a.id}</td><td class="muted">${short(a.at)}</td><td>${ic('chev')}</td></tr>`).join(''));
}

function overview() {
  const active = teams.filter(t => t.inventory?.status === 'active' && now - t.inventoryAt < 900).length,
    high = alerts.filter(a => ['High', 'Critical'].includes(a.severity));
  return top('Security overview', teams.length === 1 ? teams[0].client + ' · ' + teams[0].service : 'All groups · Managed security services') +
    `<div class="cards">${metric('endpoints','Active endpoints',active+' / '+teams.length,'Wazuh reporting','endpoints')+
 metric('detections','Detections',alerts.length,alerts.filter(a=>a.test).length+' labelled as tests','detections','blue')+
 metric('detections?sev=Priority','High & critical',high.length,high.filter(a=>a.test).length+' labelled as tests','response','red')+
 metric('cases','IRIS cases',cases.length,alerts.filter(a=>a.cases.length).length+' linked alerts','cases','purple')}</div>
 <div class="grid">${activity()}${donut()}</div>
 <section class="panel"><div class="cardhead"><h2>Recent detections</h2>${go('detections','View all')}</div>${alertTable(alerts.slice(0,5))}</section>`;
}

function inventory() {
  return top('Endpoints', 'Wazuh inventory and connection status', link(WZ, 'Open Wazuh')) + '<div class="cols">' + teams.map(t => {
    const v = t.inventory;
    if (!v) return wrap(empty(t.host + ' inventory unavailable'));
    const state = now - t.inventoryAt > 900 ? 'stale' : v.status;
    return wrap(`<div class="row"><h2>${e(t.host)}</h2>${chip(state)}</div><p class="sub">${e(t.group+' · '+t.service)}</p>` +
      meta({
        'Agent ID': String(t.agent).padStart(3, '0'),
        'Operating system': v.system,
        'Architecture': v.arch,
        'Agent': v.version,
        'Last check (WAT)': date(t.inventoryAt),
        [t.agent ? 'Heartbeat (WAT)' : 'Role']: t.agent ? date(v.beat) : 'Local manager',
        'OS inventory (WAT)': date(v.at),
        'Processes': v.processes.length,
        'Monitored files': v.files.toLocaleString()
      }) +
      `<div class="row">${go('processes?host='+t.group,'Inspect processes')}${go('files?host='+t.group,'File changes')}</div>`);
  }).join('') + '</div>';
}
const opts = (arr, k, v) => arr.map(o => `<option value="${e(o[0])}" ${(filter[k]||v)===o[0]?'selected':''}>${e(o[1])}</option>`).join('');

function records() {
  const ps = page === 'processes',
    file = page === 'files';
  const nfiles = teams.reduce((n, t) => n + (t.inventory?.files || 0), 0);
  return top(pages[page], ps ? 'Wazuh process inventory at the last observation. Select a row to inspect its parent.' : file ? nfiles.toLocaleString() + ' files in the Wazuh baseline · Changes forwarded to IRIS' : 'Wazuh alerts recorded in IRIS, including labelled exercises.', link(WZ, 'Open Wazuh')) +
    `<div class="filters"><input type="search" id="find" aria-label="Search records" placeholder="${ps?'Search by process, PID or endpoint':'Search by title, rule, event or IRIS ID'}" value="${e(filter.q)}">
 ${teams.length>1?`<select data-filter="host" aria-label="Endpoint">${opts([['','All endpoints'],...teams.map(t=>[t.group,t.host])],'host','')}</select>`:''}
 ${ps?'':`<select data-filter="sev" aria-label="Severity">${opts([['','All severities'],['Priority','High & critical'],...sev.map(x=>[x,x])],'sev','')}</select>
 <select data-filter="test" aria-label="Test label">${opts([['','All activity'],['0','Exclude tests'],['1','Tests only']],'test','')}</select>`}
 ${filter.day||filter.case?`<span class="tag">${filter.day?e(filter.day):'Case #'+e(filter.case)}</span>`:''}
 <button class="btn" id="clear">Reset</button></div><section class="panel" id="records"></section>`;
}

function list() {
  const ps = page === 'processes',
    file = page === 'files',
    q = (filter.q || '').trim().toLowerCase();
  const all = (ps ? procs : alerts).filter(a =>
    (!filter.host || a.t.group === filter.host) && (!file || a.fim) &&
    (ps || ((!filter.day || key(a.at) === filter.day) && (!filter.case || a.cases.includes(Number(filter.case))) &&
      (!filter.sev || (filter.sev === 'Priority' ? ['High', 'Critical'].includes(a.severity) : a.severity === filter.sev)) &&
      (!filter.test || Number(filter.test) === Number(a.test)))) && [a.t.host, a.t.group, ...(ps ? [a.pid, a.name, a.parent] : [a.title, a.rule, a.id, '#' + a.id, a.event, a.file, a.status])].join(' ').toLowerCase().includes(q));
  const size = 12,
    n = Math.max(1, Math.ceil(all.length / size)),
    p = filter.pos = Math.min(n, Math.max(1, filter.pos || 1)),
    start = (p - 1) * size,
    rows = all.slice(start, start + size);
  $('#records').innerHTML = (ps ? table(['Process', 'PID', 'Parent PID', 'Endpoint', 'Observed (WAT)', ''], rows.map(a => `<tr data-alert="p${a.t.group}-${a.pid}"><td><button data-alert="p${a.t.group}-${a.pid}">${e(a.name)}</button></td><td>${a.pid}</td><td>${a.parent}</td><td>${e(a.t.host)}</td><td>${short(a.seen)}</td><td>${ic('chev')}</td></tr>`).join('')) : alertTable(rows, file)) +
    `<div class="pager"><span class="muted">${all.length?start+1:0}–${start+rows.length} of ${all.length}</span><div class="flex"><button class="btn" data-step="-1" ${p<=1?'disabled':''}>Previous</button><button class="btn" data-step="1" ${p>=n?'disabled':''}>Next</button></div></div>`;
}

function evidence() {
  return top('Forensic evidence', 'Velociraptor collections registered in IRIS. Open the console for the original result rows.', link(VR, 'Open Velociraptor')) +
    `<div class="cols">${flows.map(f=>wrap(`<span class="caps">${f.t.group} · IRIS #${f.id}</span><h2>${e(f.artifacts.join(', ')||'Collection')}</h2><p class="sub">${e(f.t.host)}</p>`+
 meta({'Flow ID':f.flow,'Collected (WAT)':date(f.at),'Result rows':f.rows,'Source':'Velociraptor'})+
 `<div class="line"><button class="btn" data-copy="${e(f.flow)}">${ic('copy')} Copy flow ID</button>${link(f.t.iris,'Group dashboard')}</div>`)).join('')}</div>` +
    (!flows.length ? empty('No collections recorded for this view.') : '') +
    wrap('<h2>Verify the evidence</h2><p class="sub">Match the flow ID and host in Velociraptor. Compare collection time with the event time in IRIS. A later host snapshot alone cannot establish which process ran during an earlier incident.</p><div class="line">' + go('cases', 'Find the assigned tasks') + '</div>');
}

function caseIndex() {
  return top('IRIS cases', 'Assigned case directory. Check IRIS for current status, owners and notes.') +
    '<div class="cols">' + cases.map(c => {
      const total = alerts.filter(a => a.cases.includes(c.id)).length;
      return wrap(`<div class="row"><b class="text">${c.t.group} · Case #${c.id}</b><span class="tag">${total} linked alerts</span></div><div class="spacer"></div><h2>${e(c.name)}</h2><p class="sub">${e(c.t.client)} · ${e(c.t.host)}</p><p class="soft">${e(c.action)}</p><p class="muted">Endpoint tasks ${e(c.tasks.join(', '))}</p><div class="line">${link(c.t.iris,'IRIS dashboard',true)}${total?`<a class="btn" href="#detections?case=${c.id}">Linked alerts</a>`:''}<a class="btn" href="#response?case=${c.id}">Draft note</a></div>`);
    }).join('') + '</div>';
}

function response() {
  const a = alerts.find(x => x.id === Number(filter.alert));
  const allowed = cases.filter(c => !a || a.t.group === c.t.group),
    c = allowed.find(x => x.id === Number(filter.case)) || allowed.find(x => a?.cases.includes(x.id)) || allowed[0];
  const flow = flows.find(f => f.t.group === c.t.group);
  const draft = [c.t.group + ' | IRIS case #' + c.id + ' | ' + c.name, 'Endpoint ' + c.t.host,
    ...(a ? ['IRIS alert #' + a.id + ' · ' + a.title + (a.test ? ' (labelled test)' : ''), 'Wazuh event ' + a.event + ' · Rule ' + a.rule + ' · ' + date(a.at) + ' WAT', ...(a.cases.includes(c.id) ? [] : ['Link to this case requires verification.'])] : []),
    ...(flow ? ['Collection to review · ' + flow.flow + ' · IRIS #' + flow.id] : []), '', 'Observations and supporting evidence', '', 'Impact and remaining uncertainty', '', 'Proposed response, approval and rollback', '', 'Verification and follow-up', ''
  ].join('\n');
  return top('Response', 'Prepare an investigation note for review. Nothing is submitted automatically.') +
    `<div class="grid">${wrap(`<h2>Investigation note</h2><div class="line"><label for="target">Case</label><select id="target">${allowed.map(v=>`<option value="${v.id}" ${c.id===v.id?'selected':''}>#${v.id} · ${e(v.name)}</option>`).join('')}</select></div><textarea id="note" aria-label="Investigation note" spellcheck="true">${e(draft)}</textarea><p class="small">Drafts stay in this tab. Copy your note before changing cases, refreshing or leaving.</p><div class="line"><button class="btn primary" data-copy="note">${ic('copy')} Copy note</button>${link(c.t.iris,'Open IRIS')}</div>`)}
 ${wrap(`<h2>Review before taking action</h2><p class="soft">${e(c.action)}</p><p>1. Confirm the host, times and evidence sources.</p><p class="bottom">2. Paste the note into the correct IRIS case and request approval.</p><p class="bottom">3. Use your assigned automation workflow only after approval. Record the outcome in IRIS.</p><div class="line">${link(AUTO,'Covain Automation')}</div>`)}</div>`;
}

function detail(id) {
  let body;
  if (id.startsWith('p')) {
    let p = procs.find(a => 'p' + a.t.group + '-' + a.pid === id);
    if (!p) return;
    const parent = procs.find(x => x.t === p.t && x.pid === p.parent),
      children = procs.filter(x => x.t === p.t && x.parent === p.pid);
    body = `<h2>${e(p.name)}</h2><div class="sub">Wazuh process inventory</div>` + meta({
        'Endpoint': p.t.host,
        'PID': p.pid,
        'Parent PID': p.parent,
        'Parent': parent?.name || 'Outside this snapshot',
        'State code': p.state,
        'Observed (WAT)': date(p.seen)
      }) +
      `<h3>Child processes (${children.length})</h3><div class="line">${children.map(x=>`<button class="btn" data-alert="p${x.t.group}-${x.pid}">${e(x.name)} · ${x.pid}</button>`).join('')||'None in this snapshot'}</div><p class="soft">This view shows observed process relationships. Command lines and environment variables are excluded.</p>` + link(WZ, 'Open Wazuh');
  } else {
    const a = alerts.find(x => x.id === Number(id));
    if (!a) return;
    body = `<h2>${e(a.title)}</h2><div class="line">${chip(a.severity)} ${test(a)} ${chip(a.status)}</div>` +
      meta({
        'IRIS alert': '#' + a.id,
        'Group': a.t.group,
        'Endpoint': a.t.host,
        'Event (WAT)': date(a.at),
        'Wazuh event': a.event || 'Unavailable',
        'Rule': a.rule,
        'Wazuh level': a.level,
        ...(a.fim ? {
          'File name': a.file || 'Withheld'
        } : {}),
        'Linked case': a.cases.length ? '#' + a.cases.join(', #') : 'No assigned case linked'
      }) +
      `<p class="soft">${a.test?'The original alert is labelled as a test. Keep that label in your investigation.':'Check the original evidence and confirm whether this activity was expected.'}</p><div class="line"><a class="btn primary" href="#response?alert=${a.id}">Draft note</a>${link(a.t.iris,'Open IRIS')}${link(WZ,'Wazuh')}</div>`;
  }
  drawer.innerHTML = `<div class="row"><b>Evidence details</b><button class="icon" id="close" aria-label="Close details">${ic('close')}</button></div>` + body;
  drawer.showModal();
  drawer.scrollTop = 0;
}

function render() {
  if (!data) return;
  if (drawer.open) drawer.close();
  let [tab, args] = location.hash.slice(1).split('?');
  page = Object.hasOwn(pages, tab) ? tab : 'overview';
  filter = Object.fromEntries(new URLSearchParams(args || ''));
  filter.pos = 1;
  document.title = pages[page] + ' · Covain Endpoint Security';
  $('#crumb').innerHTML = '<span>Endpoint Security</span><i>/</i>' + pages[page];
  document.querySelectorAll('#nav a').forEach(a => {
    a.classList.toggle('on', a.hash === '#' + page);
    a.setAttribute('aria-current', a.classList.contains('on') ? 'page' : 'false')
  });
  $('#avatar').innerText = selected || data.scope.length === 1 && data.scope[0] || 'All';
  $('#teams').innerHTML = data.scope.length > 1 ? `<select aria-label="Group scope" id="scope"><option value="">All groups</option>${data.teams.map(t=>`<option value="${t.group}" ${selected===t.group?'selected':''}>${e(t.group+' · '+t.client)}</option>`).join('')}</select>` : ic('team') + 'Group ' + data.scope[0][1];
  main.innerHTML = ({
    overview,
    endpoints: inventory,
    detections: records,
    processes: records,
    files: records,
    forensics: evidence,
    cases: caseIndex,
    response
  })[page]();
  if ($('#records')) list();
  main.insertAdjacentHTML('beforeend', `<div class="bottom small">Times shown in WAT (UTC+1) · Snapshot data · ${teams.map(t=>e(t.group+' '+t.host)).join(' / ')}</div>`);
  window.scrollTo(0, 0);
}
async function load() {
  $('#refresh').disabled = true;
  try {
    const r = await fetch('./data', {
      cache: 'no-store',
      redirect: 'error'
    });
    if (!r.ok) throw Error();
    data = await r.json();
    now = data.now;
    if (!data.scope.includes(selected)) selected = '';
    feed();
    render();
  } catch (err) {
    data = null;
    drawer.close();
    $('#teams').innerHTML = '';
    $('#avatar').innerHTML = '';
    main.innerHTML = wrap('<h2>Evidence unavailable</h2><p class="sub">Refresh this page or reopen Endpoint Security from Authentik.</p><div class="line"><a class="btn" href="./">Reconnect</a></div>');
  } finally {
    $('#refresh').disabled = false
  }
}
document.addEventListener('input', ev => {
  if (ev.target.id === 'find') {
    filter.q = ev.target.value;
    filter.pos = 1;
    list()
  }
});
document.addEventListener('change', ev => {
  const el = ev.target;
  if (el.id === 'scope') {
    selected = el.value;
    feed();
    history.replaceState(null, '', '#' + page);
    render()
  }
  if (el.dataset.filter) {
    filter[el.dataset.filter] = el.value;
    filter.pos = 1;
    list()
  }
  if (el.id === 'target') location.hash = 'response?case=' + el.value + (filter.alert ? '&alert=' + encodeURIComponent(filter.alert) : '');
});
document.addEventListener('click', async ev => {
  const b = ev.target.closest('button,[data-alert],[data-go]');
  if (!b) return;
  const d = b.dataset;
  if (d.go) location.hash = d.go;
  if (d.alert) detail(d.alert);
  if (d.step) {
    filter.pos += Number(d.step);
    list()
  }
  if (b.id === 'clear') {
    history.replaceState(null, '', '#' + page);
    render()
  }
  if (b.id === 'close') drawer.close();
  if (b.id === 'refresh') await load();
  if (d.copy) {
    try {
      await navigator.clipboard.writeText(d.copy === 'note' ? $('#note').value : d.copy);
      notify('Copied to clipboard')
    } catch {
      if (d.copy === 'note') $('#note').select();
      notify('Select the text and copy it manually.')
    }
  }
});
document.addEventListener('keydown', ev => {
  if (ev.key === 'Escape') menu(false);
  if (ev.target.hasAttribute('data-go') && ['Enter', ' '].includes(ev.key)) {
    ev.preventDefault();
    location.hash = ev.target.dataset.go
  }
});
window.addEventListener('hashchange', render);
window.addEventListener('pageshow', ev => {
  if (ev.persisted) load()
});
load();
