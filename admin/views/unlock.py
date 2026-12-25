"""The bar that says whether changes are locked, waiting for the owner's answer, or open, on every page.

The browser keeps the unlock's key in localStorage, which other ports of the same host name can't read, and adds
it to whatever is sent to a locked route. The server decides; this only shows it and saves a refused attempt."""

from __future__ import annotations

import json
import re

from ..unlock import FIELD, HEADER, OPEN

BAR = ("<div class='lockbar' data-state='locked'><strong>Locked</strong>"
       "<span>You can look, start, stop and revoke. Changes need an unlock.</span></div>")

CSS = """
.lockbar{display:flex;gap:6px 12px;align-items:center;flex-wrap:wrap;min-height:54px;padding:8px 22px;border-bottom:1px solid var(--line);background:#eef1f5;}
.lockbar button{margin-left:auto;}
.lockbar[data-state=waiting]{background:#fff6df;border-color:#ecd9a3;}
.lockbar[data-state=unlocked]{background:#e9f8ef;border-color:#a9dfbc;}
.lockbar[data-state=off]{background:#fff0f0;border-color:#efb3b3;}
.lockbar .code{font:700 22px/1 ui-monospace,Menlo,Consolas,monospace;letter-spacing:.16em;background:#fff;border:1px solid #ecd9a3;border-radius:6px;padding:6px 6px 6px 10px;}
.lockbar .why{color:#8c1f1f;}
.lockbar .left{font-variant-numeric:tabular-nums;}
form.is-locked button[type=submit]{opacity:.55;}
.caller-settings .lockbar{border:1px solid var(--line);border-radius:6px;padding:8px 12px;}
.banner.waiting{background:#fff6df;border-color:#ecd9a3;}
"""

_OPEN_FORMS = json.dumps(["^" + re.sub(r"\\\{.*?\\\}", "[^/]+", re.escape(path)) + "$"
                          for method, path in sorted(OPEN) if method == "POST"])

JS = r"""
window.ToolstackLock=(()=>{
 const KEY='toolstack.unlock',open=__OPEN__.map(p=>new RegExp(p));
 let mine=null,server='',why='',busy=false,ticks=0;
 const read=()=>{try{mine=JSON.parse(localStorage.getItem(KEY));}catch(e){}};
 const keep=v=>{mine=v;try{v?localStorage.setItem(KEY,JSON.stringify(v)):localStorage.removeItem(KEY);}catch(e){}};
 const left=()=>Math.max(0,Math.ceil((mine.until-Date.now())/1000));
 const state=()=>server==='off'?'off':!mine?'locked':mine.until?(left()?'unlocked':'locked'):'waiting';
 async function call(method,body){
   const r=await fetch('/unlock',{method,body,cache:'no-store',headers:mine?{'__HEADER__':mine.key}:{}});
   return {ok:r.ok,data:await r.json()};
 }
 async function look(){
   try{const {ok,data}=await call('GET');if(!ok||!data.state)return;
     server=data.state;
     if(data.state==='unlocked')keep({...mine,until:Date.now()+data.left*1000});
     else if(data.state!=='waiting'){if(data.why)why=data.why;if(mine)keep(null);}
   }catch(e){return;}
   render();
 }
 async function ask(){
   if(busy)return;busy=true;why='';render();
   const csrf=document.querySelector('input[name=_csrf]').value;
   try{const {ok,data}=await call('POST',new URLSearchParams({_csrf:csrf}));
     if(ok&&data.key)keep({key:data.key,code:data.code});else if(data.state)server=data.state;else why=data.detail||'That did not work.';
   }catch(e){why='The admin page did not answer. Try again.';}
   busy=false;render();
 }
 async function end(){try{await call('DELETE');}catch(e){}keep(null);why='';render();}
 const node=(tag,text,cls)=>{const n=document.createElement(tag);n.textContent=text;if(cls)n.className=cls;return n;};
 const press=(text,run)=>{const b=node('button',text);b.type='button';b.disabled=busy;b.onclick=run;return b;};
 const clock=()=>{const s=left();return Math.floor(s/60)+':'+String(s%60).padStart(2,'0')+' left';};
 function fill(bar){
   const now=state(),key=[now,why,busy,mine&&mine.code].join('|');
   if(bar.dataset.shown===key){const t=bar.querySelector('.left');if(t)t.textContent=clock();return;}
   const had=bar.contains(document.activeElement);
   bar.dataset.shown=key;bar.dataset.state=now;
   const parts={
     locked:()=>[node('strong','Locked'),why?node('span',why,'why'):node('span','You can look, start, stop and revoke. Changes need an unlock.'),press(busy?'Sending the card…':'Unlock',ask)],
     waiting:()=>[node('strong','Waiting for you in Nod'),node('span','Approve the card with this code:'),node('span',mine.code,'code'),press('Cancel',end)],
     unlocked:()=>[node('strong','Unlocked'),node('span',clock(),'left'),press('Lock now',end)],
     off:()=>[node('strong','Not protected yet'),node('span','Whoever signs in can change everything. Trust a device on the host to add the unlock: python3 -m admin trust-device NAME')],
   }[now]();
   bar.replaceChildren(...parts);
   if(had)bar.querySelector('button')?.focus();
 }
 const needs=form=>form.method==='post'&&!open.some(p=>p.test(new URL(form.action).pathname));
 function render(){
   document.querySelectorAll('.lockbar').forEach(fill);
   const shut=['locked','waiting'].includes(state());
   document.querySelectorAll('form').forEach(f=>f.classList.toggle('is-locked',shut&&needs(f)));
 }
 function bar(){const b=node('div','','lockbar');fill(b);return b;}
 // Whether a change may be sent now. Until the server has said it uses unlocks at all, let it decide.
 function may(){
   if(!server||['off','unlocked'].includes(state()))return true;
   why=state()==='waiting'?why:'Nothing was sent. Unlock first, then press it again.';render();
   const shown=document.querySelector('dialog[open] .lockbar')||document.querySelector('.lockbar');
   shown.scrollIntoView({block:'nearest'});shown.querySelector('button')?.focus();return false;
 }
 const key=()=>mine?mine.key:'';
 document.addEventListener('submit',e=>{
   const form=e.target;if(!needs(form))return;
   if(!may()){e.preventDefault();e.stopImmediatePropagation();return;}
   let field=form.querySelector('input[name=__FIELD__]');
   if(!field){field=document.createElement('input');field.type='hidden';field.name='__FIELD__';form.append(field);}
   field.value=key();
 },true);
 document.addEventListener('DOMContentLoaded',()=>{
   if(!document.querySelector('.lockbar'))return;
   read();render();look();
   clearInterval(window.toolstackLockTimer);
   window.toolstackLockTimer=setInterval(()=>{
     ticks++;const now=state();
     if(now==='waiting'?ticks%2===0:now==='unlocked'&&ticks%15===0)look();
     if(mine&&mine.until&&!left()){keep(null);why='';}
     render();
   },1000);
   const busyUpdate=document.querySelector('[data-refresh]');
   clearInterval(window.toolstackRefreshTimer);
   if(busyUpdate)window.toolstackRefreshTimer=setInterval(()=>fetch(location.href).then(r=>{if(r.ok)location.reload();}).catch(()=>{}),4000);
 });
 window.addEventListener('storage',e=>{if(e.key===KEY){read();look();}});
 document.addEventListener('visibilitychange',()=>{if(!document.hidden&&server)look();});
 return {bar,may,key,look};
})();
""".replace("__OPEN__", _OPEN_FORMS).replace("__HEADER__", HEADER).replace("__FIELD__", FIELD)


def locked_view(*, user, csrf) -> str:
    from .layout import page
    return page("Locked", "<section><h2>Locked: nothing was changed</h2><p>Press Unlock above and approve the card in "
                "Nod. Then go back and send your change again.</p><p><button type='button' onclick='history.back()'>"
                "Go back</button></p></section>", user=user, csrf=csrf)
