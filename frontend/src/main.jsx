import React,{useState,useEffect} from 'react';
import {createRoot} from 'react-dom/client';
import './style.css';
async function request(path,method='GET',body){
 const res=await fetch('/api/'+path,{method,headers:body?{'Content-Type':'application/json'}:{},body:body?JSON.stringify(body):undefined});
 if(!res.ok) throw Error('Request failed ('+res.status+'). Check the event schema or server.');
 return res.json();
}
function App(){
 const [d,setD]=useState(null),[error,setError]=useState(''),[busy,setBusy]=useState(false),[filter,setFilter]=useState('all'),[search,setSearch]=useState('');
 const refresh=async()=>setD(await request('dashboard'));
 useEffect(()=>{refresh().catch(e=>setError(e.message))},[]);
 async function run(fn){setBusy(true);setError('');try{await fn();await refresh()}catch(e){setError(e.message)}finally{setBusy(false)}}
 async function upload(file){if(!file)return;await run(async()=>{if(file.size>3000000)throw Error('Choose a JSON file smaller than 3 MB.');await request('events','POST',JSON.parse(await file.text()))})}
 const timeline=d?.timeline||[], max=Math.max(1,...timeline.map(t=>t.allow+t.deny+t.login_failure));
 const alerts=(d?.alerts||[]).filter(a=>filter==='all'||(filter==='open'?!a.reviewed:a.reviewed));
 const events=(d?.events||[]).filter(e=>[e.src_ip,e.dst_ip,e.action,e.protocol,String(e.dst_port)].some(v=>v.toLowerCase().includes(search.toLowerCase())));
 return <main><header><div className="brand"><span className="mark">◈</span><div><h1>Network Security Monitor</h1><p>Defensive SOC lab · Offline event analysis</p></div></div><div className="actions"><button onClick={()=>run(()=>request('demo','POST'))} disabled={busy}>Load sample logs</button><label className="upload">Import JSON<input type="file" accept=".json,application/json" disabled={busy} onChange={e=>{upload(e.target.files[0]);e.target.value=''}}/></label></div></header>
 <div className="notice"><span className="dot"/> Local training workspace <span>Heuristic alerts require manual investigation. No live network capture.</span></div>
 {error&&<p className="error" role="alert">{error}</p>}
 <section className="metrics">{[['Total events',d?.total,'blue'],['Denied connections',d?.denied,'orange'],['Failed logins',d?.login_failures,'red'],['Open alerts',d?.open_alerts,'purple']].map(([name,value,c])=><article key={name}><p>{name}</p><b className={c}>{value??'—'}</b></article>)}</section>
 <section className="panel"><div className="heading"><div><h2>Event activity</h2><p>Most recent 60 populated UTC minutes</p></div><div className="legend"><span>● Allowed</span><span>● Denied</span><span>● Login failure</span></div></div>
 <div className="chart" role="img" aria-label={timeline.map(t=>t.minute+' '+(t.allow+t.deny+t.login_failure)+' events').join('; ')||'No events yet'}>{timeline.length?timeline.map(t=><div className="bar-column" key={t.minute} title={t.minute+' | Allowed '+t.allow+' | Denied '+t.deny+' | Failed '+t.login_failure}><div className="stack"><div style={{height:100*t.login_failure/max+'%'}} className="failed"/><div style={{height:100*t.deny/max+'%'}} className="denied"/><div style={{height:100*t.allow/max+'%'}} className="allowed"/></div><small>{t.minute.slice(11,16)}</small></div>):<p className="empty">Load sample logs or import authorized events to get started.</p>}</div></section>
 <section className="panel"><div className="heading"><div><h2>Alert queue</h2><p>Review rule matches before drawing conclusions.</p></div><select aria-label="Filter alerts" value={filter} onChange={e=>setFilter(e.target.value)}><option value="all">All alerts</option><option value="open">Open</option><option value="reviewed">Reviewed</option></select></div><div className="scroll"><table><thead><tr><th>Severity</th><th>Detection</th><th>Source</th><th>UTC time</th><th>Matches</th><th>Status</th></tr></thead><tbody>{alerts.map(a=><tr key={a.id}><td><span className={'pill '+a.severity}>{a.severity}</span></td><td>{a.rule}</td><td className="mono">{a.source}</td><td>{a.timestamp.slice(11,19)}</td><td>{a.count}</td><td><button disabled={busy} onClick={()=>run(()=>request('alerts/'+a.id,'PATCH',{reviewed:!a.reviewed}))}>{a.reviewed?'Reopen':'Mark reviewed'}</button></td></tr>)}</tbody></table>{!alerts.length&&<p className="empty">No alerts in this view.</p>}</div></section>
 <section className="panel"><div className="heading"><div><h2>Event explorer</h2><p>Latest 200 events</p></div><input aria-label="Search events" placeholder="Filter IP, action, port…" value={search} onChange={e=>setSearch(e.target.value)}/></div><div className="scroll"><table><thead><tr><th>UTC timestamp</th><th>Source IP</th><th>Destination IP</th><th>Port</th><th>Protocol</th><th>Action</th></tr></thead><tbody>{events.map((e,i)=><tr key={i}><td>{e.timestamp.replace('T',' ').slice(0,19)}</td><td className="mono">{e.src_ip}</td><td className="mono">{e.dst_ip}</td><td>{e.dst_port}</td><td>{e.protocol}</td><td>{e.action}</td></tr>)}</tbody></table>{!events.length&&<p className="empty">No matching events.</p>}</div></section><footer>Local SOC learning project · Synthetic sample data · <a href="https://talhasiddiqui.dev">Talha Siddiqui</a></footer></main>
}
createRoot(document.getElementById('root')).render(<App/>);
