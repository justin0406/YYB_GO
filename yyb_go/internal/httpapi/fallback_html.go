package httpapi

const fallbackIndexHTML = `<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>YYB Go 控制台</title>
<body style="margin:0;background:oklch(0.974 0.004 250);color:oklch(0.19 0.025 252);font-family:system-ui,-apple-system,BlinkMacSystemFont,'Segoe UI','Microsoft YaHei',sans-serif">
<main style="max-width:960px;margin:48px auto;padding:0 24px">
<section style="background:oklch(1 0 0);border:1px solid oklch(0.885 0.012 250);border-radius:8px;padding:24px">
<h1 style="margin:0 0 8px;font-size:24px">YYB Go 控制台</h1>
<p style="margin:0 0 20px;color:oklch(0.43 0.025 252)">资源模板未找到，服务仍可通过以下入口使用。</p>
<p style="display:flex;gap:10px;flex-wrap:wrap;margin:0">
<a style="padding:10px 12px;border-radius:8px;background:oklch(0.54 0.205 3);color:oklch(1 0 0);text-decoration:none" href="/scan">扫码添加</a>
<a style="padding:10px 12px;border-radius:8px;border:1px solid oklch(0.885 0.012 250);color:inherit;text-decoration:none" href="/docs/index.html">Swagger 文档</a>
<a style="padding:10px 12px;border-radius:8px;border:1px solid oklch(0.885 0.012 250);color:inherit;text-decoration:none" href="/openapi.json">OpenAPI JSON</a>
</p>
</section>
</main>
</body></html>`

const fallbackLoginHTML = `<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>登录 - YYB Go 控制台</title>
<body style="margin:0;min-height:100vh;display:grid;place-items:center;background:oklch(0.974 0.004 250);color:oklch(0.19 0.025 252);font-family:system-ui,-apple-system,BlinkMacSystemFont,'Segoe UI','Microsoft YaHei',sans-serif">
<main style="width:min(380px,calc(100vw - 32px));background:oklch(1 0 0);border:1px solid oklch(0.885 0.012 250);border-radius:12px;padding:32px">
<h1 style="margin:0 0 4px;font-size:18px;text-align:center">YYB Go 控制台</h1>
<p style="margin:0 0 22px;font-size:13px;color:oklch(0.43 0.025 252);text-align:center">请登录后继续</p>
<p id="err" style="display:none;background:oklch(0.955 0.032 25);color:oklch(0.55 0.18 25);border-radius:8px;padding:9px 12px;font-size:13px;margin:0 0 14px">用户名或密码不正确</p>
<form method="post" action="/login">
<input type="hidden" name="next" id="next" value="/">
<label for="username" style="display:block;font-size:13px;margin:0 0 6px">用户名</label>
<input id="username" name="username" required style="width:100%;height:40px;border:1px solid oklch(0.885 0.012 250);border-radius:8px;padding:0 12px;font-size:14px;margin:0 0 14px">
<label for="password" style="display:block;font-size:13px;margin:0 0 6px">密码</label>
<input id="password" name="password" type="password" required style="width:100%;height:40px;border:1px solid oklch(0.885 0.012 250);border-radius:8px;padding:0 12px;font-size:14px;margin:0 0 18px">
<button type="submit" style="width:100%;height:42px;border:0;border-radius:8px;background:oklch(0.54 0.205 3);color:#fff;font-size:14px;font-weight:700;cursor:pointer">登 录</button>
</form>
</main>
<script>
const P=new URLSearchParams(location.search);
if(P.get('error'))document.getElementById('err').style.display='block';
const N=P.get('next');
if(N&&N.startsWith('/')&&!N.startsWith('//'))document.getElementById('next').value=N;
</script>
</body></html>`

const fallbackScanHTML = `<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>扫码添加账号</title>
<body style="margin:0;min-height:100vh;display:grid;place-items:center;background:oklch(0.974 0.004 250);color:oklch(0.19 0.025 252);font-family:system-ui,-apple-system,BlinkMacSystemFont,'Segoe UI','Microsoft YaHei',sans-serif">
<main style="width:min(420px,calc(100vw - 32px));background:oklch(1 0 0);border:1px solid oklch(0.885 0.012 250);border-radius:8px;padding:24px;text-align:center">
<h1 style="margin:0 0 8px;font-size:22px">扫码添加账号</h1>
<p id="s" style="margin:0 0 18px;color:oklch(0.43 0.025 252)">正在生成二维码</p>
<div id="qr" style="width:240px;height:240px;margin:0 auto 18px;display:grid;place-items:center;border:1px solid oklch(0.885 0.012 250);border-radius:8px;background:oklch(0.986 0.004 250)">请稍候</div>
<p style="display:flex;gap:10px;justify-content:center;margin:0">
<button onclick="newQR()" style="border:0;border-radius:8px;padding:10px 12px;background:oklch(0.54 0.205 3);color:oklch(1 0 0)">重新生成</button>
<a href="/" style="border:1px solid oklch(0.885 0.012 250);border-radius:8px;padding:9px 12px;color:inherit;text-decoration:none">返回首页</a>
</p>
</main>
<script>
let sid,gen=0,timer=null;
function stopPoll(){if(timer){clearTimeout(timer);timer=null}}
function schedulePoll(g){if(g!==gen||!sid)return;timer=setTimeout(()=>poll(g),500)}
async function api(url,options){
 const resp=await fetch(url,options);
 if(resp.status===401){location.href='/login?next='+encodeURIComponent(location.pathname);throw new Error('unauthorized')}
 const text=await resp.text();
 let data=null;
 try{data=text?JSON.parse(text):null}catch(e){data=text}
 const isEnvelope=data&&typeof data==='object'&&!Array.isArray(data)&&Object.prototype.hasOwnProperty.call(data,'code')&&Object.prototype.hasOwnProperty.call(data,'msg')&&Object.prototype.hasOwnProperty.call(data,'data');
 if(!resp.ok||(isEnvelope&&data.code!==0)){throw new Error(isEnvelope?data.msg:'HTTP '+resp.status)}
 return isEnvelope?data.data:data;
}
async function newQR(){
 stopPoll();
 const g=++gen;
 sid=null;
 document.getElementById('qr').textContent='请稍候';
 document.getElementById('s').textContent='正在生成二维码';
 try{
  const r=await api('/qr',{method:'POST'});
  if(g!==gen)return;
  sid=r.session_id;
  const img=document.createElement('img');
  img.alt='二维码'; img.style.width='240px'; img.style.height='240px'; img.src=r.image_url;
  const qr=document.getElementById('qr'); qr.textContent=''; qr.appendChild(img);
  document.getElementById('s').textContent='等待扫码';
  schedulePoll(g);
 }catch(e){if(g===gen)document.getElementById('s').textContent='获取二维码失败: '+(e&&e.message?e.message:e)}
}
async function poll(g){
 if(g!==gen||!sid)return;
 let r;
 try{r=await api('/qr/'+sid+'/poll')}catch(e){schedulePoll(g);return}
 if(g!==gen)return;
 document.getElementById('s').textContent=r.status;
 if(r.status==='authorized'){
  stopPoll();
  try{
   const a=await api('/qr/'+sid+'/confirm',{method:'POST'});
   if(g!==gen)return;
   document.getElementById('s').textContent='添加成功: '+(a.nickname||a.openid);
  }catch(e){if(g===gen)document.getElementById('s').textContent='入库失败: '+(e&&e.message?e.message:e)}
  return;
 }
 if(['expired','cancelled','unknown'].includes(r.status)){stopPoll();return}
 schedulePoll(g);
}
newQR();
</script></body></html>`

var openAPISpec = newOpenAPISpec()
