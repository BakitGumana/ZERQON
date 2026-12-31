import {useEffect,useRef,useState} from "react"
import {authedURL} from "./api"
import "./landing.css"

function Signal(){
 const ref=useRef<HTMLCanvasElement>(null)
 const [paused,setPaused]=useState(()=>matchMedia("(prefers-reduced-motion: reduce)").matches)
 useEffect(()=>{
  const el=ref.current!,ctx=el.getContext("2d")!
  const points:number[][]=[]
  const {sin,cos,PI}=Math
  // Trefoil centerline with a moving orthonormal frame.
  for(let i=0;i<360;i++){
   const t=i*PI/180, x=sin(t)+2*sin(2*t),y=cos(t)-2*cos(2*t),z=-sin(3*t)
   const dx=cos(t)+4*cos(2*t),dy=-sin(t)+4*sin(2*t),dz=-3*cos(3*t)
   const m=Math.hypot(dx,dy),n=Math.hypot(m,dz)
   for(let j=0;j<86;j++){
    const a=j*PI/43+t*2, u=.69*cos(a),v=.69*sin(a)
    points.push([x-u*dy/m-v*dx*dz/(m*n), y+u*dx/m-v*dy*dz/(m*n),z+v*m/n,i,j])
   }
  }
  let frame=0,last=-100,visible=true
  const observer=new IntersectionObserver(([e])=>{visible=e.isIntersecting})
  observer.observe(el)
  const draw=(time:number)=>{
   if(!paused)frame=requestAnimationFrame(draw)
   if(!visible||time-last<40)return
   last=time
   const t=paused?0:time/1700, angle=.37+.22*sin(t*.45),tilt=.23+.17*cos(t*.37)
   ctx.clearRect(0,0,1120,1000)
   ctx.globalCompositeOperation='lighter'
   const colors=['#555b66','#777e89','#aeb4be','#d2d5db','#eef0f3','#ffffff']
   ctx.fillStyle=colors[3]
   for(const [x,y,z,i,j] of points){
    const X=x*cos(angle)-y*sin(angle),Y=x*sin(angle)+y*cos(angle)
    const Z=z*cos(tilt)+Y*sin(tilt),s=135/(1-Z*.052)
    const light=(1+cos(i*.05236-t*1.55))/2, beam=light**10
    const alpha=.26+.17*Z+.24*light+.24*beam
    ctx.globalAlpha=Math.max(.08,Math.min(1,alpha))
    ctx.fillStyle=colors[Math.min(5,Math.max(0,Math.floor(2.5+Z+beam*2)))]
    const size=(j%8===0?3.2:2.25)+beam*.85
    ctx.fillRect(560+s*X,460+s*(Y*cos(tilt)-z*sin(tilt)),size,size)
   }
  }
  draw(0)
  return ()=>{cancelAnimationFrame(frame);observer.disconnect()}
 },[paused])
 return <div className="z-signal">
  <canvas width="1120" height="1000" ref={ref} aria-hidden="true"/>
  <div className="z-reticle" aria-hidden="true"><i>+</i><i>+</i><i>+</i><i>+</i></div>
  <button onClick={()=>setPaused(!paused)} aria-label={paused?"Resume animation":"Pause animation"}>{paused?'PLAY':'PAUSE'}</button>
 </div>
}

const workflow=[
 ["Scope","Choose a workspace and confirm which systems you have permission to assess.","Workspace","Portal QA","In scope","portal.example"],
 ["Coverage","See which checks ran and where missing context limited the assessment.","Completed","20 checks","Skipped","3 checks"],
 ["Evidence","Open a finding to review what was observed and why it received its verdict.","Observation","Cache policy absent","Verdict","Needs review"],
 ["Report","Share a readable report with your team or export structured results for review.","Document","HTML · Markdown","Structured","JSON · SARIF"]
]
const cards=[
 ["Console","Web console","Follow module progress and open the evidence drawer without leaving the assessment. Keyboard shortcuts speed up triage."],
 ["Console","Workspaces","Group assessments by application and add business context so a report explains which assets are affected."],
 ["Console","Notes & triage","Attach notes to findings and retain false-positive decisions for the next review."],
 ["Console","Monitoring & compare","Compare two runs to see new, resolved and changed findings. Check their scope before marking a fix complete."],
 ["Console","Engagement archive","Organize related tasks and templates. ZIP archives include a SHA-256 manifest for integrity checks."],
 ["Console","Evidence & retest","Review the saved request, response and difference. Compare the verdict after a retest with the original record."],
 ["Traffic","Traffic workbench","Inspect recorded exchanges, review interception decisions, and import HAR files for offline analysis."],
 ["Traffic","Repeater","Compare request drafts, recorded responses and changes in headers or bodies side by side."],
 ["Traffic","Shared browser","View Chromium sessions and see which participant has control. An operator can take over the session."],
 ["Traffic","Website scraper","Review the inventory of pages, scripts and API references. Export records as Markdown, JSON, CSV or ZIP."],
 ["Traffic","Hammer","Review grouped content discovery results. The operator decides which observations belong in the findings list."],
 ["Traffic","Role comparison","Review differences in access across two signed-in roles and an anonymous session."],
 ["AI","Chat AI","Return to saved conversations and inspect the tool results behind a response. Review actions that require approval."],
 ["AI","Autonomous campaigns","Review the plan, task limits and approval history for a goal. Operators can stop a campaign and inspect its evidence."],
 ["AI","AI analyst","Read a quick triage or a deeper review alongside the original verdict. Model suggestions leave that verdict intact."],
 ["AI","Model routing","Use local Ollama or configure hosted providers by task. Check model priority, fallback order and usage logs."],
 ["AI","Graph & coverage","Trace a task from its goals to recorded observations. The coverage ledger separates completed checks from skipped ones."],
 ["AI","Skills & MCP","The project includes 15 skill packs and 5 MCP tools for connecting console workflows with compatible clients."],
 ["Engine","CLI & automation","The console and command line share the same engine. CI policies can flag findings for review."],
 ["Engine","YAML templates","Reusable definitions keep check descriptions, severity and matching rules together in version control."],
 ["Engine","Task isolation","Isolated workers use separate Docker networks. A proxy records allowed and denied connections outside the worker."],
 ["Engine","Browser verification","Browser-based checks use Chrome or Edge to record runtime observations alongside static evidence."],
 ["Engine","Ghidra integration","An optional operator-provided service adds code references, strings and call graphs to review workflows."],
 ["Engine","Report formats","Choose HTML for readers, Markdown for notes, JSON for structured data or SARIF for compatible review tools."]
]
const verdicts=[
 ["Suspected","The sample account page lacks an explicit cache policy. The analyst still needs to check how private content is stored.","Cache policy missing","Manual review"],
 ["Vulnerable","In this example, the browser retained private content after sign-out. The same behavior appeared in both test runs.","Private content retained","Confirmed twice"],
 ["Inconclusive","The sample responses varied between runs. The available evidence cannot reliably establish the behavior.","Inconsistent results","Review context"],
 ["Filtered","The recorded response came from a web application firewall. It does not establish how the application would respond.","Intermediary response","Excluded from totals"]
]
// Illustrative exchanges, one pair per verdict above. A leading "!" marks the
// line the verdict rests on.
const exchanges=[
 [["Sign-in page","GET /login","200 OK","Content-Type: text/html","Cache-Control: no-store"],["Account page","GET /account","200 OK","Content-Type: text/html","!Cache-Control: not set"]],
 [["Signed in","GET /account","200 OK","Source: server","Hello, Sam"],["After sign-out","GET /account","200 OK","Source: browser cache","!Hello, Sam"]],
 [["Run 1","GET /account","200 OK","Content-Type: text/html","!Cache-Control: not set"],["Run 2","GET /account","200 OK","Content-Type: text/html","!Cache-Control: no-store"]],
 [["Normal request","GET /account","200 OK","Server: portal","Account overview"],["Test request","GET /account","403 Forbidden","!Server: example-waf","Request blocked"]]
]
function Details(){
 const [cat,choose]=useState("Console")
 const [query,search]=useState("")
 const [v,pick]=useState(0)
 const current=verdicts[v]
 const results=cards.filter(row=>query.trim()?row.join(" ").toLowerCase().includes(query.trim().toLowerCase()):row[0]===cat)
 return <>
 <section id="evidence"><div className="z-label">02　 /　 EVIDENCE</div><h2>What earns a verdict?</h2>
 <p className="z-intro">ZERQON compares each observation with normal responses, flags misleading error pages and records whether the result repeats. Explore four possible outcomes for the same example page.</p>
 <div className="z-controls">{verdicts.map(([title],i)=><button key={title} aria-pressed={v===i} onClick={()=>pick(i)}>{title}</button>)}</div>
 <div className="z-panel" aria-live="polite">
 <div className="z-record"><div><div className="z-label">ILLUSTRATIVE RECORD　 /　 0{v+1}</div><h3>{current[2]}</h3><p>{current[1]}</p></div><div>{[['Page','portal.example/account'],['Verdict',current[0]],['Review',current[3]]].map(([k,a])=><div key={k} className="z-line">{k}<b>{a}</b></div>)}</div></div>
 <div className="z-compare">{exchanges[v].map(([title,...lines])=><figure key={title}><figcaption>{title}</figcaption><pre>{lines.map(line=>line.startsWith("!")?<mark key={line}>{line.slice(1)}</mark>:<span key={line}>{line}</span>)}</pre></figure>)}</div>
 </div>
 </section>
 <section id="features"><div className="z-label">03　 /　 CAPABILITIES</div><h2>Inside the toolkit.</h2>
 <div className="z-controls">{["Console","Traffic","AI","Engine"].map(c=><button key={c} aria-pressed={!query.trim()&&cat===c} onClick={()=>{choose(c);search("")}}>{c}</button>)}<input type="search" aria-label="Search capabilities" placeholder="Search all 24 capabilities" value={query} onChange={e=>search(e.target.value)}/></div>
 <div className="z-grid">{results.map(([group,title,body])=><div key={title}><span>{group.toUpperCase()}　 /　 {String(cards.findIndex(c=>c[1]===title)+1).padStart(2,"0")}</span><h3>{title}</h3><p>{body}</p></div>)}</div>
 {!results.length&&<p>No matches. <button className="z-clear" onClick={()=>search("")}>Clear search</button></p>}</section>
 <section id="local"><div className="z-label">04　 /　 WORKSPACE</div><h2>What stays local?</h2>
 {[
 ["Console & storage","The console listens on 127.0.0.1. Standard assessments use SQLite. The autonomous engine uses PostgreSQL for task coordination."],
 ["Models & data sharing","Local Ollama runs on your machine. Hosted model providers can receive assessment context. Review your provider settings before sharing sensitive evidence."],
 ["Coverage & limits","The documented catalog includes 9 reconnaissance modules and 50 vulnerability checks. Scope, dependencies and task limits determine which checks run."]
 ].map(([key,body])=><details key={key}><summary>{key}</summary><p>{body}</p></details>)}</section></>
}
type Props={onLaunch:()=>void;onModules:()=>void;skip:boolean;onSkip:(skip:boolean)=>void}
// Documented catalog size, shown until the connected engine reports its own.
const CATALOG_MODULES=59
export default function Landing({onLaunch,onModules,skip,onSkip}:Props){
 const [count,setCount]=useState<number|null>(null)
 const [step,setStep]=useState(2)
 useEffect(()=>{
  const c=new AbortController()
  fetch(authedURL('/api/modules'),{signal:c.signal}).then(r=>r.ok?r.json():null).then(m=>{
    if(Array.isArray(m)&&m.length)setCount(m.length)
  }).catch(()=>{})
  return ()=>c.abort()
 },[])
 const item=workflow[step]
 return <main className="z-home" id="main" tabIndex={-1}>
 <nav><a href="#main" className="z-word"><svg viewBox="0 0 40 36" width="38" fill="currentColor" aria-hidden="true"><path d="M6 2H40L30 12H0ZM14 15H26L9 33H0ZM17 24H40L34 34H8Z"/></svg>ZERQON</a>
 <div className="z-links"><a href="#workflow">Workflow</a><a href="#evidence">Evidence</a><a href="#features">Capabilities</a><button onClick={onModules}>Modules</button></div>
 <button className="z-outline" onClick={onLaunch}>Launch console <svg width="14" height="14" viewBox="0 0 16 16" aria-hidden="true" style={{verticalAlign:"middle"}}><path d="M2 14L14 2M3 2H14V13" fill="none" stroke="currentColor" strokeWidth="1.7"/></svg></button></nav>
 <div className="z-hero"><div className="z-copy">
 <div className="z-label"><i/> LOCAL WORKSPACE　 /　 WEB PENTESTING</div>
 <h1>Test the app.<br/><em>Prove the risk.</em></h1>
 <p>ZERQON is a local web vulnerability scanner. Review request and response evidence, compare assessments, and track fixes in one console.</p>
 <div className="z-actions"><button className="z-hot" onClick={onLaunch}>Launch console <span><svg width="14" height="14" viewBox="0 0 16 16" aria-hidden="true" style={{verticalAlign:"middle"}}><path d="M2 14L14 2M3 2H14V13" fill="none" stroke="currentColor" strokeWidth="1.7"/></svg></span></button><button className="z-outline" onClick={onModules}>Browse modules</button></div>
 <div className="z-note">•　Only test systems you own or have permission to assess.</div>
 <label className="z-skip"><input type="checkbox" checked={skip} onChange={e=>onSkip(e.target.checked)}/>Skip this page next time</label>
 </div><Signal/></div>
 <div className="z-strip">{[[count??CATALOG_MODULES,'Modules'],['15','Skill packs'],['05','MCP tools'],['04','Report formats']].map(([n,k])=><div key={k}><strong>{n}</strong>{k}</div>)}</div>
 <section id="workflow"><div className="z-label">01　 /　 WORKFLOW</div><h2>Inside an assessment.</h2>
 <div className="z-split"><div>{workflow.map(([name],i)=><button className="z-step" aria-pressed={step===i} key={name} onClick={()=>setStep(i)}><span>0{i+1}</span>{name}<b><svg width="14" height="14" viewBox="0 0 16 16" aria-hidden="true" style={{verticalAlign:"middle"}}><path d="M2 14L14 2M3 2H14V13" fill="none" stroke="currentColor" strokeWidth="1.7"/></svg></b></button>)}</div>
 <div className="z-panel" aria-live="polite"><div className="z-label">SAMPLE　 /　 {item[0].toUpperCase()}</div><p>{item[1]}</p>{[2,4].map(j=><div className="z-line" key={j}>{item[j]}<b>{item[j+1]}</b></div>)}</div></div>
 </section>
 <Details/>
 <footer><b>ZERQON</b><a href="#main">Back to top</a><button className="z-hot" onClick={onLaunch}>Launch console <svg width="14" height="14" viewBox="0 0 16 16" aria-hidden="true" style={{verticalAlign:"middle"}}><path d="M2 14L14 2M3 2H14V13" fill="none" stroke="currentColor" strokeWidth="1.7"/></svg></button></footer>
 </main>
}
