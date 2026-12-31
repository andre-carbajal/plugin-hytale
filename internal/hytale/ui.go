package hytale

import (
	"encoding/json"

	sdk "github.com/andre-carbajal/naviserver-plugin-sdk"
)

func defaultDraftConfigJSON() string {
	props := Manifest().Types[0].Configuration.Properties
	defaults := make(map[string]any, len(props))
	for k, schema := range props {
		if k == keyPort || k == keyPatchline {
			continue
		}
		if schema.Default != nil {
			defaults[k] = schema.Default
		}
	}
	encoded, err := json.Marshal(defaults)
	if err != nil {
		panic(err)
	}
	return string(encoded)
}

var CreationHTML = sdk.RenderCreateHTML(sdk.CreatePageSpec{
	Title:    "Hytale setup",
	ExtraCSS: `[hidden]{display:none !important}.auth-step{display:grid;gap:12px}.config-step{display:grid;gap:14px}.auth-box{border:1px solid var(--border-color);border-radius:8px;padding:12px;display:grid;gap:8px}.auth-code{font-family:monospace;font-size:1.1em;font-weight:700;letter-spacing:0.08em}.auth-row{display:flex;gap:8px;align-items:center}.auth-row input{flex:1}`,
	BodyHTML: `<form id="form">
<div id="authStep" class="auth-step">
<div id="authBox" class="auth-box" hidden>
<strong>Hytale account authentication required</strong>
<span>Open this URL in your browser and sign in with your Hytale account to authorize downloads:</span>
<div class="auth-row"><input id="authUrl" type="text" readonly><button id="copyUrl" type="button">Copy URL</button></div>
<span>Authorization code: <code id="authCode" class="auth-code"></code></span>
<div class="auth-row"><button id="resetAuth" type="button">Generate new code</button></div>
</div>
<div id="retryRow" class="auth-row" hidden><button id="retryAuth" type="button">Retry Hytale authentication</button></div>
</div>
<div id="configStep" class="config-step" hidden>
<label>Server name<input id="name" required minlength="3" maxlength="100"></label>
<section>
<label>Channel<select id="patchline">
<option value="release" selected>Release</option>
<option value="pre-release">Pre-release</option>
</select></label>
<label>Hytale version<select id="version" required disabled></select></label>
</section>
<section>
<label>Memory (MiB)<input id="ram" type="number" min="1024" max="65536" step="256" value="4096"></label>
<label>Max players<input id="maxPlayers" type="number" min="1" max="1000" value="100"></label>
</section>
</div>
<div id="status" role="status">Waiting for NaviServer…</div></form>`,
	ScriptJS: `const el=id=>document.getElementById(id),B=window.NaviCreateBridge,defaultConfiguration=` + defaultDraftConfigJSON() + `;let generation=0,current=false,authenticated=false,versions=[],pollTimer=null;
function setStatus(text){B.setStatus(el('status'),text);}
function sanitizeInt(raw,min,max,fallback){const n=Number(raw);if(!Number.isInteger(n)||n<min||n>max)return fallback;return n;}
function clearPoll(){if(pollTimer!==null){clearTimeout(pollTimer);pollTimer=null;}}
function showAuthStep(opts){
  const url=opts?.url||'',code=opts?.code||'',showBox=Boolean(url||code),showRetry=Boolean(opts?.showRetry);
  el('authStep').hidden=false;
  el('configStep').hidden=true;
  el('authUrl').value=url;
  el('authCode').textContent=code;
  el('authBox').hidden=!showBox;
  el('retryRow').hidden=!showRetry;
}
function showConfigStep(){
  el('authStep').hidden=true;
  el('authBox').hidden=true;
  el('retryRow').hidden=true;
  el('authUrl').value='';
  el('authCode').textContent='';
  el('configStep').hidden=false;
}
function draft(){
const ram=sanitizeInt(el('ram').value,1024,65536,4096);
const MaxPlayers=sanitizeInt(el('maxPlayers').value,1,1000,100);
const serverName=el('name').value.trim();
const configuration={...defaultConfiguration,patchline:el('patchline').value,ram,MaxPlayers,ServerName:serverName||'Hytale Server'};
const version=el('version').value;
const valid=authenticated&&current&&versions.includes(version)&&el('form').checkValidity()&&serverName.length>=3;
B.draft(valid,{name:serverName,version,configuration});
}
function transient(error){const message=String(error?.message||error).toLowerCase(),http=message.match(/(?:provider\s+)?http\s+(\d{3})/);if(http){const status=Number(http[1]);return status===408||status===425||status===429||status>=500;}if(/no compatible|unsupported|invalid/.test(message))return false;return /timed out|timeout|temporar|unavailable|offline|network|fetch|connection|provider|extension operation failed|operation unavailable or not authorized/.test(message);}
function copyInputValue(inputEl,onDone){
  const val=inputEl?.value||'';
  if(!val)return;
  const fallback=()=>{
    try{inputEl.focus?.();inputEl.select?.();if(typeof document.execCommand==='function'&&document.execCommand('copy')){onDone(true);return;}}catch{}
    onDone(false);
  };
  if(navigator.clipboard&&typeof navigator.clipboard.writeText==='function'){
    navigator.clipboard.writeText(val).then(()=>onDone(true),fallback);
    return;
  }
  fallback();
}
async function refresh(resetAuth=false,isPoll=false){
clearPoll();
const ticket=++generation,previous=el('version').value;
if(!isPoll){
  current=false;versions=[];el('version').disabled=true;B.choices(el('version'),[],previous);
  if(resetAuth||!authenticated){
    authenticated=false;
    showAuthStep({showRetry:false});
  }
  draft();
  setStatus(resetAuth?'Starting Hytale login…':(authenticated?'Loading Hytale versions…':'Checking Hytale authentication…'));
}
for(let attempt=0;attempt<3;attempt++){
  try{
    const data=await B.rpc('create.options',{patchline:el('patchline').value,resetAuth:!!resetAuth});
    if(ticket!==generation)return;
    if(data&&data.authenticated===false){
      authenticated=false;
      if(data.authPending&&(data.verificationUrl||data.userCode)){
        if(!isPoll||el('authBox').hidden||el('authUrl').value!==data.verificationUrl||el('authCode').textContent!==data.userCode){
          showAuthStep({url:data.verificationUrl,code:data.userCode,showRetry:false});
        }
        setStatus(data.message||'Waiting for Hytale browser authentication…');
        draft();
        pollTimer=setTimeout(()=>{if(ticket===generation)void refresh(false,true);},2500);
        return;
      }
      showAuthStep({showRetry:true});
      setStatus(data.message||'Hytale authentication failed. Try again.');
      draft();
      return;
    }
    authenticated=true;
    showConfigStep();
    const available=Array.isArray(data?.versions)?data.versions:[];
    versions=available;
    B.choices(el('version'),available,previous);
    current=available.includes(el('version').value);
    el('version').disabled=!available.length;
    setStatus(current?'':'No compatible Hytale versions are currently offered.');
    draft();
    return;
  }catch(error){
    if(ticket!==generation)return;
    if(attempt<2&&transient(error)){
      setStatus(` + "`Hytale provider unavailable; retrying automatically (${attempt+1}/2)…`" + `);
      await new Promise(resolve=>setTimeout(resolve,attempt===0?500:1500));
      if(ticket!==generation)return;
      continue;
    }
    authenticated=false;
    current=false;versions=[];B.choices(el('version'),[],previous);el('version').disabled=true;
    showAuthStep({showRetry:true});
    setStatus(error.message||'Unable to check Hytale authentication. Try again.');
    draft();
    return;
  }
}}
B.connect({form:el('form'),onReady:()=>refresh(false)});
el('form').addEventListener('submit',event=>event.preventDefault());
el('form').addEventListener('input',draft);
el('patchline').addEventListener('change',()=>refresh(false));
el('version').addEventListener('change',draft);
el('resetAuth').addEventListener('click',()=>refresh(true));
el('retryAuth').addEventListener('click',()=>refresh(true));
el('copyUrl').addEventListener('click',()=>copyInputValue(el('authUrl'),ok=>setStatus(ok?'Verification URL copied to clipboard. Waiting for login…':'Copy failed; copy the URL from the box above.')));`,
})

var AccountHTML = sdk.RenderCreateHTML(sdk.CreatePageSpec{
	Title:    "Hytale Account",
	ExtraCSS: `[hidden]{display:none !important}.panel{display:grid;gap:14px;max-width:640px}.card{border:1px solid var(--border-color);border-radius:10px;padding:16px;display:grid;gap:10px}.auth-details{display:grid;gap:8px}.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}.row input{flex:1;min-width:220px}.code{font-family:monospace;font-size:1.15em;font-weight:700;letter-spacing:0.08em}`,
	BodyHTML: `<div class="panel">
<div class="card">
<h2 style="margin:0">Hytale Downloader Account</h2>
<p style="margin:0;opacity:0.8">Link your Hytale account via OAuth2 device authorization so NaviServer can check versions and download dedicated server files.</p>
<div id="state" role="status">Checking authentication status…</div>
<div id="authDetails" class="auth-details" hidden>
<div class="row"><input id="verifyUrl" type="text" readonly><button id="copyBtn" type="button">Copy URL</button></div>
<div>Authorization code: <code id="verifyCode" class="code"></code></div>
</div>
<div class="row">
<button id="loginBtn" type="button">Link / Refresh Hytale Account</button>
<button id="logoutBtn" type="button">Sign Out</button>
</div>
</div>
</div>`,
	ScriptJS: `const el=id=>document.getElementById(id),B=window.NaviCreateBridge;let pollTimer=null;
function clearPoll(){if(pollTimer!==null){clearTimeout(pollTimer);pollTimer=null;}}
function copyInputValue(inputEl,onDone){
  const val=inputEl?.value||'';
  if(!val)return;
  const fallback=()=>{
    try{inputEl.focus?.();inputEl.select?.();if(typeof document.execCommand==='function'&&document.execCommand('copy')){onDone(true);return;}}catch{}
    onDone(false);
  };
  if(navigator.clipboard&&typeof navigator.clipboard.writeText==='function'){
    navigator.clipboard.writeText(val).then(()=>onDone(true),fallback);
    return;
  }
  fallback();
}
function render(res){
clearPoll();
if(res?.authenticated){
  el('authDetails').hidden=true;
  el('state').textContent='Authenticated'+(res.latestVersion?' — Latest release: '+res.latestVersion:'');
  return;
}
if(res?.authPending&&(res.verificationUrl||res.userCode)){
  el('authDetails').hidden=false;
  el('verifyUrl').value=res.verificationUrl||'';
  el('verifyCode').textContent=res.userCode||'';
  el('state').textContent='Waiting for browser authentication…';
  pollTimer=setTimeout(()=>void loadStatus(),2500);
  return;
}
el('authDetails').hidden=true;
el('state').textContent=res?.message||'Not signed in to Hytale.';
}
async function loadStatus(){
try{render(await B.rpc('account.status',{}));}
catch(err){el('state').textContent=err.message||'Unable to check Hytale status.';}
}
async function startLogin(){
clearPoll();
el('state').textContent='Starting OAuth2 device login…';
try{render(await B.rpc('account.login',{}));}
catch(err){el('state').textContent=err.message||'Unable to start Hytale login.';}
}
async function logout(){
clearPoll();
try{render(await B.rpc('account.logout',{}));}
catch(err){el('state').textContent=err.message||'Unable to sign out.';}
}
B.connect({onReady:loadStatus});
el('loginBtn').addEventListener('click',startLogin);
el('logoutBtn').addEventListener('click',logout);
el('copyBtn').addEventListener('click',()=>copyInputValue(el('verifyUrl'),ok=>{el('state').textContent=ok?'Verification URL copied to clipboard. Waiting for authentication…':'Copy failed; copy the URL from the box above.';}));`,
})
