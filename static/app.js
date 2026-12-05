const $ = id => document.getElementById(id);
const bytes = n => { n=Number(n||0); const u=['B','KiB','MiB','GiB','TiB']; let i=0; while(n>=1024&&i<u.length-1){n/=1024;i++;} return `${n.toFixed(i?2:0)} ${u[i]}`; };
const duration = s => { s=Number(s||0); const d=Math.floor(s/86400); s%=86400; const h=Math.floor(s/3600),m=Math.floor((s%3600)/60),x=s%60; return `${d?d+'d ':''}${String(h).padStart(2,'0')}:${String(m).padStart(2,'0')}:${String(x).padStart(2,'0')}`; };
const esc = s => String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
async function load(){
 try{
  const r=await fetch('/api/dashboard',{cache:'no-store'}); if(r.status===401){location.href='/login';return;} if(!r.ok) throw new Error(await r.text()); const d=await r.json();
  $('status').textContent='Online'; $('status').className='pill ok'; $('online').textContent=d.summary.online||0;
  $('todayUp').textContent=bytes(d.today.upload_bytes); $('todayDown').textContent=bytes(d.today.download_bytes); $('allTotal').textContent=bytes(d.summary.total_bytes);
  $('updated').textContent=`Updated ${new Date(d.generated_at).toLocaleTimeString()}`;
  $('sessions').innerHTML=d.active_sessions.length?d.active_sessions.map(s=>`<tr><td><b>${esc(s.username)}</b><small>${esc(s.callingstationid)}</small></td><td>${esc(s.framedipaddress)}</td><td>${duration(s.session_seconds)}</td><td>${bytes(s.upload_bytes)}</td><td>${bytes(s.download_bytes)}</td><td>${bytes(s.total_bytes)}</td><td><span class="age ${Number(s.update_age_seconds)>120?'stale':''}">${s.update_age_seconds==null?'n/a':s.update_age_seconds+'s'}</span></td></tr>`).join(''):'<tr><td colspan="7" class="empty">No active PPPoE sessions</td></tr>';
  $('auth').innerHTML=d.recent_auth.map(a=>`<tr><td>${esc(a.username)}</td><td><span class="result ${a.reply==='Access-Accept'?'accept':'reject'}">${esc(a.reply)}</span></td><td>${a.authdate?new Date(a.authdate).toLocaleString():'-'}</td></tr>`).join('');
 }catch(e){$('status').textContent='Error';$('status').className='pill error';console.error(e)}
}
const REFRESH_MS=Math.max(2,window.REFRESH_SECONDS||5)*1000;
async function poll(){ await load(); setTimeout(poll, REFRESH_MS); }
poll();
