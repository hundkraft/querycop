// Querycop Dashboard JavaScript
// Extracted from inline <script> for CSP compliance (F-12)

var cardsEl=document.getElementById('cards'),statusDot=document.getElementById('statusDot'),statusText=document.getElementById('statusText'),countBadge=document.getElementById('countBadge'),toastsEl=document.getElementById('toasts');
var knownIds=new Set();

// Authentication: cookie-based (preferred)
function authHeaders(){
  var h={'Content-Type':'application/json'};
  return h;
}
// Auth status check + login UI
function checkAuth(){
  var authEl=document.getElementById('authStatus');
  if(!authEl)return;
  fetch('/auth/me',{credentials:'same-origin'}).then(function(r){
    return r.json();
  }).then(function(data){
    if(data.authenticated){
      authEl.innerHTML='<span style="color:var(--green)">Authenticated</span>'+(data.role?' ('+data.role+')':'')+'<a href="#" data-act="logout" style="color:var(--text-dim);text-decoration:underline;margin-left:8px">Logout</a>';
    } else {
      // OIDC 有効判定 (副作用なし)
      fetch('/auth/oidc/available',{credentials:'same-origin'}).then(function(r){
        return r.json();
      }).then(function(d){
        if(d.available){
          authEl.innerHTML='<a href="/auth/oidc/login" style="color:var(--blue);text-decoration:underline">SSO Login</a>';
        } else {
          renderAPIKeyLogin(authEl);
        }
      }).catch(function(){
        renderAPIKeyLogin(authEl);
      });
    }
  }).catch(function(){
    authEl.innerHTML='<span style="color:var(--text-dim)">Auth check failed</span>';
  });
}
// API-key login form. Shown when the admin API is key-protected (the default:
// ADMIN_API_KEY is required to start) and OIDC is not configured. Without this
// the dashboard is unusable from a browser — /requests answers 401 and the
// approval queue stays empty, even though quickstart tells operators to open
// the dashboard and click Approve. The key is exchanged for a session cookie
// via POST /auth/login; it is never stored client-side.
function renderAPIKeyLogin(authEl){
  authEl.innerHTML=
    '<div style="display:flex;flex-direction:column;gap:6px">'+
      '<span style="color:var(--text-dim)">Not authenticated</span>'+
      '<input id="apiKeyInput" type="password" autocomplete="current-password" '+
        'placeholder="Admin API key" aria-label="Admin API key" '+
        'style="width:100%;box-sizing:border-box;padding:5px 8px;border-radius:6px;'+
        'border:1px solid var(--border);background:var(--bg);color:var(--text);font-size:.85rem">'+
      '<button data-act="login" '+
        'style="padding:5px 8px;border-radius:6px;border:0;cursor:pointer;'+
        'background:var(--blue);color:#fff;font-size:.85rem">Unlock dashboard</button>'+
      '<span id="apiKeyErr" style="color:var(--red);font-size:.75rem"></span>'+
    '</div>';
  var input=document.getElementById('apiKeyInput');
  if(input){
    input.addEventListener('keydown',function(e){
      if(e.key==='Enter'){e.preventDefault();doAPIKeyLogin();}
    });
  }
}
function doAPIKeyLogin(){
  var input=document.getElementById('apiKeyInput');
  var errEl=document.getElementById('apiKeyErr');
  if(!input)return;
  var key=input.value;
  if(!key){if(errEl)errEl.textContent='Enter the admin API key.';return;}
  if(errEl)errEl.textContent='';
  fetch('/auth/login',{
    method:'POST',
    headers:{'Content-Type':'application/json'},
    credentials:'same-origin',
    body:JSON.stringify({api_key:key})
  }).then(function(r){
    // Never echo the key back into the DOM or the console.
    if(!r.ok){
      if(errEl)errEl.textContent=(r.status===401?'Invalid API key.':'Login failed ('+r.status+').');
      return;
    }
    input.value='';
    // Reload so the WebSocket and every gated fetch re-run with the cookie.
    location.reload();
  }).catch(function(){
    if(errEl)errEl.textContent='Login request failed.';
  });
}
function doLogout(){
  fetch('/auth/logout',{method:'POST',credentials:'same-origin'}).then(function(){
    checkAuth();
    toast('Logged out',true);
  });
}
checkAuth();

// LIC-4 + ENTITLEMENTS-5-2: license badge / Trial countdown /
// Upgrade CTA + locked-feature UI gating. /license は認証不要 endpoint
// (handler.go::handleLicense)。結果を window.licenseStatus に保持し、
// 各タブの Pro 機能 UI が gate に使う。fetch 失敗時は fail-closed
// (status は null のまま、isFeatureEnabled は全 false → ロック表示)。
window.licenseStatus = null;
window.licenseFetchFailed = false;
function refreshLicense(){
  return fetch('/license',{credentials:'same-origin'}).then(function(r){
    if(!r.ok) throw new Error('license fetch '+r.status);
    return r.json();
  }).then(function(s){
    window.licenseStatus = s;
    window.licenseFetchFailed = false;
    renderLicenseBadge(s);
    applyProGates();
  }).catch(function(){
    // ENTITLEMENTS-5-2: fail-closed visible. Don't clear licenseStatus
    // immediately — keep last-known so a transient blip doesn't yank
    // Pro UI mid-action. Only flip the badge to a recovery hint and
    // re-apply gates (which will still respect last-known).
    window.licenseFetchFailed = true;
    renderLicenseBadge(window.licenseStatus);
  });
}
function renderLicenseBadge(s){
  var slot = document.getElementById('licenseSlot');
  if(!slot) return;
  var tier = (s && s.tier) || 'community';
  var trial = s && s.is_trial;
  var grace = s && s.in_grace_period;
  var days  = s && (typeof s.days_until_expiry === 'number') ? s.days_until_expiry : null;

  var label = tier.charAt(0).toUpperCase() + tier.slice(1);
  var badgeColor = '#94a3b8';
  if(tier==='pro') badgeColor = '#3b82f6';
  if(tier==='enterprise') badgeColor = '#a855f7';
  if(grace) badgeColor = '#f59e0b';

  var trialChip = '';
  if(trial && days != null){
    var dColor = days <= 3 ? '#ef4444' : (days <= 7 ? '#f59e0b' : '#10b981');
    trialChip = ' <span style="color:'+dColor+';margin-left:6px;font-size:.75rem">Trial: '+days+'d left</span>';
  }
  var graceChip = grace ? ' <span style="color:#f59e0b;margin-left:6px;font-size:.75rem">Grace ('+(s.grace_days_left||0)+'d)</span>' : '';

  var cta = '';
  if(tier==='community' || trial){
    cta = ' <a href="https://querycop.com/pricing" target="_blank" rel="noopener" style="color:#a5b4fc;margin-left:8px;font-size:.75rem;text-decoration:underline">Upgrade</a>';
  }

  // ENTITLEMENTS-5-2: surface license-fetch failure inline so operators
  // know why gated tabs flipped to locked. badge stays — last-known
  // tier is still relevant for "what we saw before the blip".
  var failChip = window.licenseFetchFailed
    ? ' <span style="color:#f59e0b;margin-left:6px;font-size:.75rem" title="Last /license fetch failed; retrying every 60s">License check failed (retrying...)</span>'
    : '';

  slot.innerHTML = '<span style="background:'+badgeColor+';color:#fff;padding:2px 10px;border-radius:12px;font-size:.7rem;font-weight:600">'+label+'</span>' + trialChip + graceChip + failChip + cta;
}
function isFeatureEnabled(feature){
  var s = window.licenseStatus;
  if(!s || !s.features) return false;
  return s.features.indexOf(feature) >= 0;
}
// ENTITLEMENTS-5-2: features included in the Pro tier baseline. Used
// to pick the right CTA copy in the lock card ("Upgrade to Pro" vs
// "Contact sales"). Mirrors pkg/license/license.go's
// DefaultFeaturesForTier(Pro) — kept inline to avoid a second fetch.
// Anything not in this set is treated as Enterprise-only.
var PRO_FEATURES = {
  slack_approval: true, webhook_integrations: true, persistent_audit: true,
  session_recording: true, masking: true, jit: true, break_glass: true,
  mysql: true, custom_ai_prompt: true, advanced_ai_provider: true,
  prometheus_metrics: true, cicd_gate: true, gitops_policy: true
};
// ENTITLEMENTS-5-2: pretty feature labels + short descriptions for the
// lock card. Falls back to a humanized key when a feature isn't listed.
var FEATURE_COPY = {
  jit: {
    label: 'JIT Access',
    desc: 'On-demand database credentials with TTL and audit trail. Approve scoped access without long-lived secrets.'
  },
  prometheus_metrics: {
    label: 'Prometheus Metrics',
    desc: 'Real-time query, connection, and policy-decision metrics scraped by your existing Prometheus stack.'
  }
};
function featureCopy(feature){
  if(FEATURE_COPY[feature]) return FEATURE_COPY[feature];
  return {
    label: feature.replace(/_/g,' ').replace(/\b\w/g, function(c){return c.toUpperCase()}),
    desc: 'This feature is part of a higher tier.'
  };
}
// ENTITLEMENTS-5-2: render an upgrade lock card into the panel of a
// gated tab. Replaces the panel's normal contents and intentionally
// does NOT call the gated APIs — locked tabs must not trigger 403
// noise (clean console + no audit-spam).
function renderLockCard(panelEl, feature){
  if(!panelEl) return;
  var c = featureCopy(feature);
  // PRO_FEATURES table (line ~118) is the single source of truth for
  // tier classification. Anything not in there is Enterprise-only.
  var isPro = PRO_FEATURES[feature] === true;
  var tierLabel = isPro ? 'Pro' : 'Enterprise';
  var ctaText   = isPro ? 'Upgrade to Pro' : 'Contact sales';
  var ctaHref   = isPro ? 'https://querycop.com/pricing'
                        : 'https://querycop.com/pricing#enterprise';
  panelEl.innerHTML = '<div class="glass lock-card" data-locked-feature="'+escH(feature)+'">'
    +'<div class="lock-icon">🔒</div>'
    +'<h2><span class="lock-feature">'+escH(c.label)+'</span><span class="lock-tier">'+tierLabel+'</span></h2>'
    +'<p class="lock-desc">'+escH(c.desc)+'</p>'
    +'<a class="lock-cta" href="'+ctaHref+'" target="_blank" rel="noopener">'+ctaText+' →</a>'
    +'</div>';
}
// ENTITLEMENTS-5-2: applyProGates marks every tab-btn[data-feature]
// .locked when its feature is not enabled, and replaces the panel
// content with the lock card. Re-runs are idempotent — switching
// from Community → Pro after a license refresh restores the original
// panel scaffold (we keep a one-time copy of the initial innerHTML
// in window.__panelTemplates).
window.__panelTemplates = window.__panelTemplates || {};
function applyProGates(){
  var tabs = document.querySelectorAll('.tab-btn[data-feature]');
  for (var i=0;i<tabs.length;i++){
    var b = tabs[i];
    var f = b.getAttribute('data-feature');
    // data-tab-name is set in index.html alongside data-feature, so
    // every gated tab carries it. We don't fall back to onclick parsing
    // — if data-tab-name is missing, that's a bug in index.html and
    // skipping the row surfaces it (no silent half-gating).
    var tabName = b.getAttribute('data-tab-name');
    if(!tabName) continue;
    var panel = document.getElementById('tab-'+tabName);
    if(!panel) continue;

    // Snapshot the original panel HTML on first sight so we can
    // restore it when the license upgrades back in-session.
    if(window.__panelTemplates[tabName] === undefined){
      window.__panelTemplates[tabName] = panel.innerHTML;
    }

    if(!isFeatureEnabled(f)){
      b.classList.add('locked');
      b.title = 'Requires '+(PRO_FEATURES[f] === true ? 'Pro' : 'Enterprise')+' tier — click to learn more';
      // Render lock card if the panel isn't already showing one for
      // this feature (idempotent re-runs from the 60s refresh).
      var existing = panel.querySelector('.lock-card[data-locked-feature="'+f+'"]');
      if(!existing){
        renderLockCard(panel, f);
      }
    } else {
      b.classList.remove('locked');
      b.title = '';
      // Restore original scaffold if we previously locked this tab.
      var locked = panel.querySelector('.lock-card[data-locked-feature]');
      if(locked && window.__panelTemplates[tabName] !== undefined){
        panel.innerHTML = window.__panelTemplates[tabName];
      }
    }
  }
}
// Boot: first fetch happens immediately; renderLicenseBadge +
// applyProGates run inside refreshLicense's success/failure paths.
refreshLicense();
// ENTITLEMENTS-5-2: heartbeat downgrade observable propagation.
// /license can flip Pro → Community at any time; without this the
// dashboard would freeze on its boot-time tier until reload. 60s
// matches the heartbeat default's coarse cadence; cheap (tiny JSON).
//
// We store the interval id on window and clear before re-setting so
// re-evaluating this script (in dev / tests / hot-reload) doesn't
// stack timers.
if(window.__licenseRefreshInterval){
  clearInterval(window.__licenseRefreshInterval);
}
window.__licenseRefreshInterval = setInterval(refreshLicense, 60000);
// ENTITLEMENTS-5-2: helper for poll* functions to short-circuit when
// the tab they target is currently locked. Avoids 403 spam in the
// console + audit trail. switchTab() also skips poll for locked tabs,
// but the periodic setIntervals (audit/jit/metrics) need this guard
// independently.
function tabIsLocked(tabName){
  var btn = document.querySelector('.tab-btn[data-tab-name="'+tabName+'"]');
  return !!(btn && btn.classList.contains('locked'));
}

function setConnected(v){statusDot.className='status-dot '+(v?'on':'off');statusText.textContent=v?'Connected':'Disconnected'}

function escH(s){var d=document.createElement('div');d.textContent=s;return d.innerHTML}

function riskClass(s){return s>=80?'risk-crit':s>=50?'risk-high':s>=20?'risk-med':'risk-low'}
function riskLabel(s){return s>=80?'CRITICAL':s>=50?'HIGH':s>=20?'MEDIUM':'LOW'}

function highlightSQL(q){
  var safe=escH(q);
  var res='';
  var i=0;
  var n=safe.length;
  var keywords={
    'UPDATE':1,'DELETE':1,'DROP':1,'TRUNCATE':1,'ALTER':1,'CREATE':1,
    'INSERT':1,'SET':1,'WHERE':1,'FROM':1,'INTO':1,'VALUES':1,'AND':1,
    'OR':1,'NOT':1,'IN':1,'IS':1,'NULL':1,'JOIN':1,'ON':1,'LIMIT':1,
    'ORDER':1,'GROUP':1,'BY':1,'SELECT':1
  };

  while(i<n){
    var ch=safe.charAt(i);

    if(ch==='\''||ch==='"'){
      var quote=ch;
      res+=ch;
      i++;
      while(i<n){
        res+=safe.charAt(i);
        if(safe.charAt(i)===quote){
          if(i+1<n && safe.charAt(i+1)===quote){
            res+=quote;
            i+=2;
            continue;
          }
          i++;
          break;
        }
        i++;
      }
      continue;
    }

    if(/[a-zA-Z_]/.test(ch)){
      var start=i;
      while(i<n && /[a-zA-Z_0-9]/.test(safe.charAt(i))){
        i++;
      }
      var word=safe.substring(start,i);
      var upper=word.toUpperCase();
      if(keywords[upper]){
        if(upper==='UPDATE'||upper==='DELETE'||upper==='DROP'||upper==='TRUNCATE'){
          res+='<span class="kw-danger">'+word+'</span>';
        }else{
          res+='<span class="kw-misc">'+word+'</span>';
        }
      }else{
        res+=word;
      }
      continue;
    }

    res+=ch;
    i++;
  }
  return res;
}

function elapsed(iso){
  var s=Math.max(0,Math.floor((Date.now()-new Date(iso).getTime())/1000));
  if(s<60)return s+'s ago';
  var m=Math.floor(s/60),sec=s%60;
  if(m<60)return m+'m '+sec+'s ago';
  var h=Math.floor(m/60);return h+'h '+(m%60)+'m ago';
}

function remaining(iso){
  var ms=new Date(iso).getTime()-Date.now();
  if(ms<=0)return{text:'Expired',cls:'danger'};
  var s=Math.floor(ms/1000);
  var h=Math.floor(s/3600);var m=Math.floor((s%3600)/60);var sec=s%60;
  var cls=s<300?'danger':s<900?'warn':'';
  if(h>0)return{text:h+'h '+m+'m '+sec+'s',cls:cls};
  if(m>0)return{text:m+'m '+sec+'s',cls:cls};
  return{text:sec+'s',cls:cls};
}

function toast(msg,ok){
  var d=document.createElement('div');
  d.className='toast '+(ok?'toast-ok':'toast-err');
  d.textContent=msg;
  toastsEl.appendChild(d);
  setTimeout(function(){d.classList.add('out');setTimeout(function(){d.remove()},300)},3000);
}

function act(id,action){
  var card=document.querySelector('[data-id="'+id+'"]');
  if(!card)return;
  card.querySelectorAll('.btn').forEach(function(b){b.disabled=true});
  fetch('/'+action+'?id='+encodeURIComponent(id),{method:'POST',headers:authHeaders(),credentials:'same-origin'}).then(function(r){
    if(!r.ok)throw new Error();
    toast(action==='approve'?'Query approved':'Query rejected',action==='approve');
    card.classList.add('removing');
    setTimeout(function(){card.remove();knownIds.delete(id)},350);
  }).catch(function(){
    toast('Action failed',false);
    card.querySelectorAll('.btn').forEach(function(b){b.disabled=false});
  });
}

function renderEmpty(){
  cardsEl.innerHTML='<div class="glass empty"><div class="empty-icon">\uD83D\uDEE1\uFE0F</div><h2>No pending queries</h2><p>All clear \u2014 your database is protected</p></div>';
}

function renderCards(list){
  if(!list.length){renderEmpty();return}
  var cur=new Set(list.map(function(r){return r.id}));
  document.querySelectorAll('.card[data-id]').forEach(function(c){
    if(!cur.has(c.dataset.id)){c.classList.add('removing');setTimeout(function(){c.remove()},350)}
  });
  var hasEmpty=document.querySelector('.empty');
  if(hasEmpty)cardsEl.innerHTML='';
  list.forEach(function(r){
    if(document.querySelector('[data-id="'+r.id+'"]'))return;
    var rc=riskClass(r.risk_score),rl=riskLabel(r.risk_score);
    var d=document.createElement('div');
    d.className='card glass';d.dataset.id=r.id;
    d.innerHTML='<div class="card-top"><div class="card-meta"><div class="card-id">'+escH(r.id)+'</div><div class="query-container"><div class="query-box" id="qb-'+r.id+'"><code>'+highlightSQL(r.query)+'</code></div><div class="query-fade" id="qf-'+r.id+'"></div><button class="query-toggle-btn" id="qt-'+r.id+'" data-act="toggle-query" data-id="'+escH(r.id)+'">🔽 Show more</button></div>'+(r.risk_reason?'<div class="reason">'+escH(r.risk_reason)+'</div>':'')+'</div><div class="risk-badge '+rc+'"><div class="risk-circle">'+r.risk_score+'</div><div class="risk-label">'+rl+'</div></div></div><div class="card-bottom"><div class="card-info"><span class="timer" data-t="'+r.created_at+'">'+elapsed(r.created_at)+'</span>'+(r.db_user?'<span>user: '+escH(r.db_user)+'</span>':'')+(r.client_addr?'<span>'+escH(r.client_addr)+'</span>':'')+'</div><div class="card-actions"><button class="btn" data-act="explain" data-id="'+escH(r.id)+'" style="background:var(--glass);border:1px solid var(--border)">Why?</button><button class="btn btn-approve" data-act="approve" data-id="'+escH(r.id)+'">\u2713 Approve</button><button class="btn btn-reject" data-act="reject" data-id="'+escH(r.id)+'">\u2715 Reject</button></div></div>';
    cardsEl.appendChild(d);
    
    setTimeout(function(){
      var qb = document.getElementById('qb-'+r.id);
      var qf = document.getElementById('qf-'+r.id);
      var qt = document.getElementById('qt-'+r.id);
      if(qb && qb.scrollHeight > 120){
        if(qf) qf.style.display = 'block';
        if(qt) qt.style.display = 'inline-flex';
      } else {
        if(qf) qf.style.display = 'none';
        if(qt) qt.style.display = 'none';
      }
    }, 0);
  });
  knownIds=cur;
}

function fetchPending(){
  fetch('/requests',{headers:authHeaders(),credentials:'same-origin'}).then(function(r){
    if(!r.ok)throw new Error();
    return r.json();
  }).then(function(data){
    var list=Array.isArray(data)?data:[];
    setConnected(true);
    countBadge.textContent=list.length+' pending';
    renderCards(list);
  }).catch(function(){setConnected(false)});
}

// WebSocket接続
var ws;
var wsConnected=false;
function connectWebSocket(){
  var protocol=location.protocol==='https:'?'wss:':'ws:';
  var wsUrl=protocol+'//'+location.host+'/ws';
  // Cookie auth: WebSocket sends cookies automatically on same-origin
  ws=new WebSocket(wsUrl);
  ws.onopen=function(){
    wsConnected=true;
    setConnected(true);
    fetchPending();
    // ENTITLEMENTS-5-2: a transient disconnect may have coincided
    // with a heartbeat license downgrade; pick up the new tier
    // immediately on reconnect rather than waiting for the next 60s
    // tick of the periodic refresh.
    refreshLicense();
  };
  ws.onmessage=function(event){
    var msg=JSON.parse(event.data);
    switch(msg.type){
      case 'query.blocked':
      case 'query.approved':
      case 'query.rejected':
      case 'query.timeout':
      case 'query.policy_denied':
      case 'query.auto_approved':
        fetchPending();
        break;
      case 'audit.new':
        if(activeTab==='audit')pollAudit();
        break;
    }
  };
  ws.onclose=function(){
    wsConnected=false;
    setConnected(false);
    setTimeout(connectWebSocket,3000);
  };
  ws.onerror=function(){
    wsConnected=false;
  };
}
connectWebSocket();

// ポーリング（WebSocket未接続時のフォールバック）
setInterval(function(){if(!wsConnected)fetchPending()},2000);
setInterval(function(){document.querySelectorAll('.timer').forEach(function(t){t.textContent=elapsed(t.dataset.t)})},1000);
fetchPending();

// --- Audit Log ---
var activeTab='pending';
function switchTab(tab){
  activeTab=tab;
  document.querySelectorAll('.tab-btn').forEach(function(b){b.classList.remove('active')});
  document.querySelectorAll('.tab-content').forEach(function(c){c.classList.remove('active')});
  
  var activeBtn = document.querySelector('.tab-btn[data-tab-name="'+tab+'"]');
  if(activeBtn) activeBtn.classList.add('active');
  
  var titleEl = document.getElementById('currentTabTitle');
  if(titleEl){
    var labels = {'pending':'Pending Queries', 'audit':'Audit Log', 'jit':'JIT Access', 'metrics':'Metrics'};
    titleEl.textContent = labels[tab] || 'Dashboard';
  }
  
  closeMobileMenu();

  if(tab==='pending'){
    document.getElementById('tab-pending').classList.add('active');
  }else if(tab==='audit'){
    document.getElementById('tab-audit').classList.add('active');
    pollAudit();
  }else if(tab==='jit'){
    document.getElementById('tab-jit').classList.add('active');
    if(!tabIsLocked('jit')) pollJIT();
  }else if(tab==='metrics'){
    document.getElementById('tab-metrics').classList.add('active');
    if(!tabIsLocked('metrics')) pollMetrics();
  }
}

function evtBadgeClass(et){
  return 'evt-badge evt-'+et;
}

function fmtTime(iso){
  var d=new Date(iso);
  return d.toLocaleString();
}

function pollAudit(){
  var typeVal=document.getElementById('auditTypeFilter').value;
  var userVal=document.getElementById('auditUserFilter').value;
  var url='/audit?limit=50';
  if(typeVal)url+='&type='+encodeURIComponent(typeVal);
  if(userVal)url+='&user='+encodeURIComponent(userVal);
  fetch(url,{headers:authHeaders(),credentials:'same-origin'}).then(function(r){
    if(!r.ok)throw new Error();
    return r.json();
  }).then(function(data){
    var list=Array.isArray(data)?data:[];
    var body=document.getElementById('auditBody');
    var empty=document.getElementById('auditEmpty');
    if(!list.length){body.innerHTML='';empty.style.display='block';return}
    empty.style.display='none';
    var html='';
    list.forEach(function(e){
      html+='<tr>'
        +'<td data-label="Time">'+escH(fmtTime(e.timestamp))+'</td>'
        +'<td data-label="Event"><span class="'+evtBadgeClass(e.event_type)+'">'+escH(e.event_type)+'</span></td>'
        +'<td data-label="User">'+escH(e.db_user||'-')+'</td>'
        +'<td data-label="Query" class="q-cell" title="'+escH(e.query)+'">'+escH(e.query||'-')+'</td>'
        +'<td data-label="Score">'+e.risk_score+'</td>'
        +'<td data-label="Decision">'+escH(e.decision||'-')+'</td>'
        +'</tr>';
    });
    body.innerHTML=html;
  }).catch(function(){});
}

document.getElementById('auditTypeFilter').addEventListener('change',function(){if(activeTab==='audit')pollAudit()});
document.getElementById('auditUserFilter').addEventListener('input',function(){if(activeTab==='audit')pollAudit()});
setInterval(function(){if(activeTab==='audit')pollAudit()},5000);

// --- JIT Access ---
function submitJITRequest(){
  var requester=document.getElementById('jitRequester').value.trim();
  var reason=document.getElementById('jitReason').value.trim();
  var role=document.getElementById('jitRole').value;
  var ttl=parseInt(document.getElementById('jitTTL').value,10);
  if(!requester){toast('Requester is required',false);return}
  if(!reason){toast('Reason is required',false);return}
  fetch('/access/request',{method:'POST',headers:authHeaders(),credentials:'same-origin',body:JSON.stringify({requester:requester,reason:reason,requested_role:role,ttl_seconds:ttl})}).then(function(r){
    if(!r.ok)return r.json().then(function(d){throw new Error(d.error||'Request failed')});
    return r.json();
  }).then(function(data){
    toast('Access request submitted ('+data.id.substring(0,8)+'...)',true);
    document.getElementById('jitReason').value='';
    pollJIT();
  }).catch(function(e){toast(e.message||'Request failed',false)});
}

function jitApprove(id){
  fetch('/access/approve?id='+encodeURIComponent(id),{method:'POST',headers:authHeaders(),credentials:'same-origin'}).then(function(r){
    if(!r.ok)throw new Error();
    return r.json();
  }).then(function(data){
    toast('Request approved',true);
    showCredentialModal(data);
    pollJIT();
  }).catch(function(){toast('Approve failed',false)});
}

function jitReject(id){
  fetch('/access/reject?id='+encodeURIComponent(id),{method:'POST',headers:authHeaders(),credentials:'same-origin'}).then(function(r){
    if(!r.ok)throw new Error();
    toast('Request rejected',true);
    pollJIT();
  }).catch(function(){toast('Reject failed',false)});
}

function jitRevoke(id){
  fetch('/access/revoke?id='+encodeURIComponent(id),{method:'POST',headers:authHeaders(),credentials:'same-origin'}).then(function(r){
    if(!r.ok)throw new Error();
    toast('Session revoked',true);
    pollJIT();
  }).catch(function(){toast('Revoke failed',false)});
}

function showCredentialModal(data){
  var container=document.getElementById('modalContainer');
  container.innerHTML='<div class="modal-overlay" data-act="close-modal"><div class="modal" data-act="modal-stop"><h3>Temporary Credentials</h3><div class="cred-box"><div class="cred-label">Username</div><div class="cred-value">'+escH(data.temp_user)+'</div><br><div class="cred-label">Password</div><div class="cred-value">'+escH(data.temp_password)+'</div><br><div class="cred-label">Expires At</div><div class="cred-value">'+escH(fmtTime(data.expires_at))+'</div></div><div class="modal-warn">This password will not be shown again. Copy it now.</div><button class="btn-close" data-act="close-modal">Close</button></div></div>';
}

function closeModal(e){
  if(e&&e.target&&!e.target.classList.contains('modal-overlay'))return;
  document.getElementById('modalContainer').innerHTML='';
}

function renderJITPending(list){
  var el=document.getElementById('jitPending');
  if(!list||!list.length){el.innerHTML='<div class="glass" style="padding:24px;border-radius:16px;text-align:center;color:var(--text-dim)">No pending requests</div>';return}
  var html='';
  list.forEach(function(r){
    html+='<div class="jit-card glass"><div class="jit-card-header"><div class="jit-card-id">'+escH(r.id)+'</div><span class="jit-card-role">'+escH(r.requested_role)+'</span></div><div class="jit-card-body"><div class="jit-field"><span>Requester:</span>'+escH(r.requester)+'</div><div class="jit-field"><span>Reason:</span>'+escH(r.reason)+'</div><div class="jit-field"><span>TTL:</span>'+formatTTL(r.ttl_seconds)+'</div></div><div class="jit-card-footer"><div class="jit-meta">'+elapsed(r.created_at)+'</div><div class="card-actions"><button class="btn btn-approve" data-act="jit-approve" data-id="'+escH(r.id)+'">Approve</button><button class="btn btn-reject" data-act="jit-reject" data-id="'+escH(r.id)+'">Reject</button></div></div></div>';
  });
  el.innerHTML=html;
}

function renderJITActive(list){
  var el=document.getElementById('jitActive');
  if(!list||!list.length){el.innerHTML='<div class="glass" style="padding:24px;border-radius:16px;text-align:center;color:var(--text-dim)">No active sessions</div>';return}
  var html='';
  list.forEach(function(r){
    var rem=remaining(r.expires_at);
    html+='<div class="jit-card glass"><div class="jit-card-header"><div class="jit-card-id">'+escH(r.id)+'</div><span class="jit-card-role">'+escH(r.requested_role)+'</span></div><div class="jit-card-body"><div class="jit-field"><span>User:</span>'+escH(r.requester)+'</div><div class="jit-field"><span>Temp DB User:</span><code>'+escH(r.temp_user)+'</code></div><div class="jit-field"><span>Remaining:</span><span class="jit-countdown '+rem.cls+'" data-expires="'+escH(r.expires_at)+'">'+rem.text+'</span></div></div><div class="jit-card-footer"><div class="jit-meta">Approved by '+escH(r.approved_by||'-')+'</div><div class="card-actions"><button class="btn btn-revoke" data-act="jit-revoke" data-id="'+escH(r.id)+'">Revoke</button></div></div></div>';
  });
  el.innerHTML=html;
}

function formatTTL(s){
  if(s>=3600)return Math.floor(s/3600)+'h'+(s%3600?(' '+Math.floor((s%3600)/60)+'m'):'');
  if(s>=60)return Math.floor(s/60)+'m';
  return s+'s';
}

function pollJIT(){
  fetch('/access/requests',{headers:authHeaders(),credentials:'same-origin'}).then(function(r){
    if(!r.ok)throw new Error();return r.json();
  }).then(function(data){renderJITPending(Array.isArray(data)?data:[])}).catch(function(){});
  fetch('/access/active',{headers:authHeaders(),credentials:'same-origin'}).then(function(r){
    if(!r.ok)throw new Error();return r.json();
  }).then(function(data){renderJITActive(Array.isArray(data)?data:[])}).catch(function(){});
}

// Update JIT countdowns every second
setInterval(function(){
  document.querySelectorAll('.jit-countdown[data-expires]').forEach(function(el){
    var rem=remaining(el.dataset.expires);
    el.textContent=rem.text;
    el.className='jit-countdown'+(rem.cls?' '+rem.cls:'');
  });
},1000);

// Auto-refresh JIT tab
// ENTITLEMENTS-5-2: skip when the tab is locked (avoids 403 spam).
setInterval(function(){if(activeTab==='jit' && !tabIsLocked('jit'))pollJIT()},5000);

// --- Metrics ---
function parsePrometheusText(text){
  var result={};
  var lines=text.split('\n');
  for(var i=0;i<lines.length;i++){
    var line=lines[i].trim();
    if(!line||line.charAt(0)==='#')continue;
    var match=line.match(/^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{[^}]*\})?\s+(.+)$/);
    if(!match)continue;
    var name=match[1];
    var labels=match[2]||'';
    var value=parseFloat(match[3]);
    if(!result[name])result[name]=[];
    result[name].push({labels:labels,value:value});
  }
  return result;
}

function sumMetric(entries){
  if(!entries)return 0;
  var s=0;for(var i=0;i<entries.length;i++)s+=entries[i].value;
  return s;
}

function getGaugeValue(entries){
  if(!entries||!entries.length)return 0;
  return entries[0].value;
}

var policyColors={'allow':'#10b981','deny':'#ef4444','require_human':'#f59e0b'};

function pollMetrics(){
  fetch('/metrics',{credentials:'same-origin'}).then(function(r){
    if(!r.ok)throw new Error();
    return r.text();
  }).then(function(text){
    var m=parsePrometheusText(text);

    var totalQueries=sumMetric(m['gatekeeper_queries_total']);
    var activeConns=getGaugeValue(m['gatekeeper_connections_active']);
    var pendingReqs=getGaugeValue(m['gatekeeper_pending_requests']);
    var activeJIT=getGaugeValue(m['gatekeeper_active_jit_sessions']);

    var cardsEl=document.getElementById('metricsCards');
    cardsEl.innerHTML='<div class="metric-card glass"><div class="metric-value">'+totalQueries+'</div><div class="metric-label">Total Queries</div></div>'
      +'<div class="metric-card glass"><div class="metric-value">'+activeConns+'</div><div class="metric-label">Active Connections</div></div>'
      +'<div class="metric-card glass"><div class="metric-value">'+pendingReqs+'</div><div class="metric-label">Pending Requests</div></div>'
      +'<div class="metric-card glass"><div class="metric-value">'+activeJIT+'</div><div class="metric-label">Active JIT Sessions</div></div>';

    // Policy decisions chart
    var policyEntries=m['gatekeeper_policy_decisions_total']||[];
    var decisions={};
    for(var i=0;i<policyEntries.length;i++){
      var lm=policyEntries[i].labels.match(/decision="([^"]*)"/);
      if(!lm)continue;
      var dec=lm[1];
      decisions[dec]=(decisions[dec]||0)+policyEntries[i].value;
    }

    var chartEl=document.getElementById('policyChart');
    var legendEl=document.getElementById('policyLegend');
    var decKeys=Object.keys(decisions);
    if(!decKeys.length){
      chartEl.innerHTML='<div style="color:var(--text-dim);font-size:.85rem">No policy decisions recorded yet</div>';
      legendEl.innerHTML='';
      return;
    }

    var maxVal=0;
    for(var k in decisions)if(decisions[k]>maxVal)maxVal=decisions[k];
    var maxHeight=120;
    var html='';
    for(var j=0;j<decKeys.length;j++){
      var dk=decKeys[j];
      var v=decisions[dk];
      var h=maxVal>0?Math.max(4,Math.round((v/maxVal)*maxHeight)):4;
      var color=policyColors[dk]||'#6366f1';
      html+='<div class="policy-bar"><div class="policy-bar-count" style="color:'+color+'">'+v+'</div><div class="policy-bar-fill" style="height:'+h+'px;background:'+color+'"></div><div class="policy-bar-label">'+escH(dk)+'</div></div>';
    }
    chartEl.innerHTML=html;

    var lhtml='';
    for(var l=0;l<decKeys.length;l++){
      var dlk=decKeys[l];
      var lc=policyColors[dlk]||'#6366f1';
      lhtml+='<div class="policy-legend-item"><div class="policy-legend-dot" style="background:'+lc+'"></div>'+escH(dlk)+'</div>';
    }
    legendEl.innerHTML=lhtml;
  }).catch(function(){});
}

// ENTITLEMENTS-5-2: skip when the tab is locked (avoids 403 spam).
setInterval(function(){if(activeTab==='metrics' && !tabIsLocked('metrics'))pollMetrics()},5000);

// --- Explain / Why-blocked ---
function showExplain(id){
  fetch('/explain?id='+encodeURIComponent(id),{credentials:'same-origin'}).then(function(r){
    if(!r.ok)throw new Error('explain not available');
    return r.json();
  }).then(function(data){
    var container=document.getElementById('modalContainer');
    var html='<div class="modal-overlay" data-act="close-modal"><div class="modal" data-act="modal-stop">';
    html+='<h3>Why Blocked</h3>';
    html+='<div class="cred-box">';
    html+='<div class="cred-label">Action</div><div class="cred-value">'+escH(data.action||'-')+'</div><br>';
    html+='<div class="cred-label">Decision</div><div class="cred-value">'+escH(data.decision||'-')+'</div><br>';
    html+='<div class="cred-label">Risk Score</div><div class="cred-value">'+(data.risk_score>=0?data.risk_score:'N/A')+'</div><br>';
    html+='<div class="cred-label">Risk Reason</div><div class="cred-value">'+escH(data.risk_reason||'-')+'</div><br>';
    if(data.matched_policies&&data.matched_policies.length){
      html+='<div class="cred-label">Matched Policies</div><div class="cred-value">'+escH(data.matched_policies.join(', '))+'</div><br>';
    }
    html+='<div class="cred-label">Requires Approval</div><div class="cred-value">'+(data.requires_approval?'Yes':'No')+'</div>';
    html+='</div>';
    html+='<button class="btn-close" data-act="close-modal">Close</button>';
    html+='</div></div>';
    container.innerHTML=html;
  }).catch(function(e){toast(e.message||'Explain failed',false)});
}

// --- CSP-safe event delegation (F-12 follow-up) ---
// The page's CSP (script-src 'self', no 'unsafe-inline' /
// 'unsafe-hashes') blocks inline on* handler attributes outright, even
// when the referenced function exists. Every interactive control
// therefore carries a data-act attribute (plus data-id where it acts
// on a specific request) and routes through this single delegated
// listener on document. Because it delegates, it also covers the
// cards / JIT cards / modals that are rendered into innerHTML after
// load. closest() resolves the nearest data-act ancestor, so a click
// on the modal backdrop (data-act="close-modal") closes while a click
// inside the modal body (data-act="modal-stop") does not.
function toggleMobileMenu(){
  var sidebar = document.getElementById('sidebar');
  var overlay = document.getElementById('sidebarOverlay');
  if(sidebar && overlay){
    sidebar.classList.toggle('open');
    overlay.classList.toggle('open');
  }
}
function closeMobileMenu(){
  var sidebar = document.getElementById('sidebar');
  var overlay = document.getElementById('sidebarOverlay');
  if(sidebar && overlay){
    sidebar.classList.remove('open');
    overlay.classList.remove('open');
  }
}

function initTheme(){
  var theme = localStorage.getItem('querycop-theme') || 'dark';
  if(theme === 'light'){
    document.body.classList.add('light-mode');
    updateThemeBtn(true);
  } else {
    document.body.classList.remove('light-mode');
    updateThemeBtn(false);
  }
}
function toggleTheme(){
  var isLight = document.body.classList.toggle('light-mode');
  localStorage.setItem('querycop-theme', isLight ? 'light' : 'dark');
  updateThemeBtn(isLight);
}
function updateThemeBtn(isLight){
  var btn = document.getElementById('themeToggleBtn');
  if(btn){
    btn.innerHTML = isLight 
      ? '<span class="theme-icon">☀️</span> <span class="theme-text">Light Mode</span>'
      : '<span class="theme-icon">🌙</span> <span class="theme-text">Dark Mode</span>';
  }
}
initTheme();

function toggleQueryBox(id){
  var qb = document.getElementById('qb-'+id);
  var qt = document.getElementById('qt-'+id);
  if(!qb) return;
  qb.classList.toggle('expanded');
  var isExpanded = qb.classList.contains('expanded');
  if(qt){
    qt.innerHTML = isExpanded 
      ? '🔼 Show less' 
      : '🔽 Show more';
  }
}

document.addEventListener('click',function(e){
  var t=e.target.closest('[data-act]');
  if(!t)return;
  var a=t.getAttribute('data-act');
  var id=t.getAttribute('data-id');
  switch(a){
    case 'tab':         switchTab(t.getAttribute('data-tab-name')); break;
    case 'approve':     act(id,'approve'); break;
    case 'reject':      act(id,'reject'); break;
    case 'explain':     showExplain(id); break;
    case 'logout':      e.preventDefault(); doLogout(); break;
    case 'login':       e.preventDefault(); doAPIKeyLogin(); break;
    case 'jit-submit':  submitJITRequest(); break;
    case 'jit-approve': jitApprove(id); break;
    case 'jit-reject':  jitReject(id); break;
    case 'jit-revoke':  jitRevoke(id); break;
    case 'close-modal': closeModal(); break;
    case 'toggle-menu': toggleMobileMenu(); break;
    case 'close-menu':  closeMobileMenu(); break;
    case 'toggle-theme': toggleTheme(); break;
    case 'toggle-query': toggleQueryBox(id); break;
    case 'modal-stop':  break;
  }
});
