const items=`Overview|Dashboard|See open issues, severity and weekly trends for the selected workspace.
Overview|Workspaces|Keep project history, evidence and notes together.|Selected project:Example workspace;Environment:Staging;Owner:QA team;Retention:Local history
Overview|Chat|Ask questions about assessment results and review tool requests.|Question:What changed this week?;Sample answer:Eight issues closed and three appeared.;Source:Monday and Sunday reports
Tasks|New task|Review the authorized scope and assessment limits before a task begins.|Workspace:Example workspace;Scope:your-target.example;Mode:Safe;Status:Draft only
Tasks|Autonomous|Follow a campaign from planning through worker activity and approval gates.|Planner:Plan recorded;Workers:Idle;Human review:1 pending decision;Storage:PostgreSQL
Tasks|Live|Watch progress, module state and activity during an assessment.|09:00:Workspace loaded;09:02:Scope confirmed;09:04:Evidence review;09:05:Report ready
Tasks|History|Revisit previous assessments and compare outcomes over time.|Monday:17 open;Wednesday:15 open;Sunday:12 open
Tasks|Compare|Separate new, resolved and changed findings between two runs.
Findings|Findings|Open a record to inspect its verdict and supporting evidence.
Findings|AI analyst|Read a model-assisted summary alongside the underlying observations.|Priority:Review private page caching;Basis:Missing cache policy;Confidence:Needs analyst confirmation
Findings|Reasoning|See why observations were retained, grouped or filtered.|Observation:Identical result on two pages;Decision:Group repeated evidence;Outcome:One record retained
Findings|Reports|Preview a summary and explore HTML, Markdown, JSON and SARIF exports.
Assets|Target|Read the workspace profile and the boundaries of the assessment.|Application:Customer portal;Environment:Staging;Scope:One approved host
Assets|Recon|Review the recorded asset inventory and technology categories.|Hosts:1 in scope;Pages:24 recorded;Technologies:React and Go
Assets|Extracted|Inspect categorized artifacts with sensitive values omitted.|Page references:24;Script references:6;Sensitive fields:Redacted
Assets|Graph|Explore connections among assets, records and evidence.|Example workspace:1 application;Application:24 pages;Account page:Cache policy observation
Assets|Coverage|Distinguish completed checks from skipped or inconclusive results.|Eligible:23;Completed:20;Skipped:3;Reason:Required context unavailable
Investigate|Traffic|Review recorded exchanges, response status and timing.|09:03:Account page · 200 · 84 ms;09:04:Help page · 200 · 61 ms;09:05:Logo · 304 · 24 ms
Investigate|Brain|Review the engine’s working model of an application and its decisions.|Context:Example workspace;Observed behavior:Repeated page layout;Review note:Duplicate records grouped
Investigate|Scraper|Browse a saved inventory of pages, scripts and API references.|Pages:24;Scripts:6;References:11;Source:Archived sample
Investigate|Hammer|Review job history and grouped content discovery results.|Job:QA content inventory;Status:Archived;Results:24 pages;Duplicates:4 grouped
Investigate|Repeater|Compare saved request and response pairs side by side.|Original:Account page · 200;Follow-up:Account page · 200;Difference:Cache policy added
Investigate|Browser|Examine browser observations and rendering state for a recorded page.|Page:Help center;Viewport:Desktop;Render:Complete;Console errors:0
Agents|Registry|See available agents and their assigned responsibilities.|Planner:Task organization;Analyst:Evidence review;Reporter:Summary drafting
Agents|AI loop|Follow model decisions, review checkpoints and usage limits.|Turn:3 of 10;Last event:Draft summary prepared;State:Awaiting review
Agents|LLM|Review local and hosted model providers and data boundaries.|Local:Ollama;Hosted:OpenAI or Anthropic;Sample connection:Offline
Controls|Rules|Review interception policies and how they affect task decisions.|Scope boundary:Enforced;Sensitive actions:Human review;Unapproved action:Held
Controls|Approvals|Inspect requests waiting for a human decision and the decision record.|Request:Scope change;Requested by:Planner;State:Pending human review
Controls|Logs|Trace system events and review audit history.|09:00:Workspace opened;09:05:Report generated;09:07:Review recorded
Engine|Modules|Explore all 59 documented modules grouped by the mode that introduces them.
Engine|Templates|Review reusable definitions and their origin.|Collection:Workspace templates;Review status:Draft;Example:Header policy review
Engine|Settings|Inspect workspace defaults, storage and display preferences.|Appearance:Graphite;History:SQLite;Console:Local only;External AI:Disconnected`.split('\n').map(r=>r.split('|'))
const categories=[...new Set(items.map(r=>r[0]))],by=id=>document.getElementById(id),menu=by('chooser'),filter=by('group'),search=by('query'),dir=by('directory')
const phases=['Passive','Safe','Active','Aggressive'],bounds=[0,9,23,50,59]
by('modes').innerHTML=phases.map((m,i)=>'<div class=card>'+m+'<strong>'+bounds[i+1]+'</strong>total modules<br><br>'+['Discovery and inventory','Adds configuration checks','Adds active testing','Adds higher-impact checks'][i]+'</div>').join('')
function button(name,caption=name){let b=document.createElement('button');b.textContent=caption;b.onclick=()=>go(name);return b}
for(const c of categories){
filter.add(new Option(c,c))
let o=document.createElement("optgroup");o.label=c;menu.append(o)
for(const [,n] of items.filter(r=>r[0]===c))o.append(new Option(n,n))
}
function catalog(){
let q=search.value.trim().toLowerCase();dir.replaceChildren()
for(let [c,n,t] of items){
if(filter.value&&filter.value!==c)continue
if(![c,n,t,n==='Modules'?modules.join(' '):'',n==='Reports'?'export':''].join(' ').toLowerCase().includes(q))continue
let b=button(n);b.className='tile';b.innerHTML='<span>↗</span><label>'+c.toUpperCase()+'</label><h3>'+n+'</h3><p>'+t+'</p>';dir.append(b)}
by('count').textContent=dir.childElementCount+' / '+items.length+' VIEWS'
if(!dir.childElementCount)dir.append('No matching views. ',buttonReset())
}
function buttonReset(){let b=button('','Clear filters');b.onclick=()=>{filter.value=search.value='';catalog()};return b}
search.oninput=filter.onchange=catalog;catalog()

const frame=by('product'),screens={'New task':'scan','AI analyst':'ai','Reports':'export','Graph':'coverage','Registry':'agentregistry','Rules':'interceptrules','AI loop':'agents'}
const key=n=>screens[n]||n.toLowerCase()
function switchTo(n){menu.value=n;frame.contentWindow.postMessage({type:'zerqon-preview',screen:key(n)},'*')}
function go(n){switchTo(n);jump()}
menu.onchange=()=>switchTo(menu.value)
window.addEventListener('message',e=>{if(e.source!==frame.contentWindow)return
let item=items.find(r=>key(r[1])===e.data?.previewScreen);if(item)menu.value=item[1]})
by('expand').onclick=()=>{let full=by('console').classList.toggle('big');by('expand').textContent=full?'Close ✕':'Expand ⛶'}
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&by('console').classList.contains('big'))by('expand').click()})
