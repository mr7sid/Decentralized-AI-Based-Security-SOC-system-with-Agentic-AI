// Synthetic display fixtures only; never imported by application code.
export const jobId = '00000000-0000-4000-8000-000000000001'
export const approvalId = '00000000-0000-4000-8000-000000000002'
export const executionId = '00000000-0000-4000-8000-000000000003'
export async function installAgentFixtures(page, { signedIn = true, empty = false, failure = false, real = false, initialStatus = 'PENDING', expired = false, executionFailed = false } = {}) {
  let authenticated = signedIn, status = initialStatus, execution = null, nextError = null
  const requests = [], now = new Date().toISOString(), asset = real ? 'paynova' : 'simulation-site', ip = real ? '127.0.0.2' : '192.0.2.40'
  const analysis = { recommended_action:'REQUEST_BLOCK',reasoning:'Synthetic evidence summary for visual testing.',supporting_detection_ids:[301,302],confidence:.8,uncertainty:'Operator attestation remains necessary.' }
  const incident = { id:6,source_ip:ip,alert_name:'Controlled cross-node incident',severity:'CRITICAL',correlation_risk_score:95,status:'NEW',nodes_involved:['authentication_node','web_node'],attack_types:['Synthetic fixture classification'],triggered_rules:['TEST_RULE'],detection_ids:[301,302],event_time:now,alert_time:now }
  const job = { id:jobId,incident_id:6,asset_id:asset,fingerprint:'test-only',status:'WAITING_APPROVAL',attempts:1,created_at:now,updated_at:now,state:{ incident,
    completed:['receive_incident','retrieve_evidence','investigate_ip_history','check_enforcement_status','analyze_with_groq','validate_policy','choose_action','persist_decision','finish_or_wait_for_approval'],
    evidence:[{ id:301,node:'authentication_node',prediction:1,ml_confidence:.8,attack_type:'Synthetic auth observation',risk_score:70,triggered_rules:['TEST_RULE'],timestamp:now },{ id:302,node:'web_node',prediction:1,ml_confidence:.9,attack_type:'Synthetic web observation',risk_score:75,triggered_rules:['TEST_RULE'],timestamp:now }],
    history:[{ id:301,node:'authentication_node',risk_score:70,prediction:1,timestamp:now }],prior:{ investigations:[],approvals:[],active_blocks:[] } } }
  const policy = { block_allowed:true,reasons:[],asset_digest:'fixture-only' }, provider = { name:'injected_test_reasoner',model:'fixture-model' }
  const approval = () => ({ id:approvalId,investigation_id:jobId,incident_id:6,asset_id:asset,target_ip:ip,status,reason:'Synthetic proposal for browser tests only.',actor:status === 'PENDING' ? null : 'fixture-analyst',created_at:now,expires_at:new Date(Date.now() + (expired ? -1000 : 900000)).toISOString(),block_seconds:300 })
  let enforcement = { status:'NOT_BLOCKED',enforced:false,simulated:false,asset_id:asset,source_ip:ip,checked_at:now,record:null,execution:null,verification:null }
  const makeReceipt = failed => ({ id:executionId,approval_id:approvalId,asset_id:asset,target_ip:ip,status:failed ? 'FAILED' : real ? 'EXECUTED' : 'SIMULATED',adapter:real ? 'paynova' : 'simulation',created_at:now,detail:{ simulated:!real,enforced:real && !failed,attempt_count:1,lifecycle_status:failed ? 'FAILED' : 'ACTIVE',verification:real && !failed ? { http_status:403,source_ip:ip,asset_id:asset } : null } })
  if (executionFailed) execution = makeReceipt(true)
  if (initialStatus === 'EXECUTED') { execution = makeReceipt(false); enforcement = { ...enforcement,status:real ? 'BLOCK_APPLIED' : 'BLOCK_SIMULATED',enforced:real,simulated:!real,execution,record:{ expires_at:new Date(Date.now()+300000).toISOString() },verification:execution.detail.verification } }
  const response = () => ({ ...approval(),incident,analysis,policy,policy_action:'REQUEST_BLOCK',reasoning_provider:provider,investigation_status:job.status,enforcement,execution,freshness:{ evidence_matches:true,asset_matches:true,expired } })
  const events = [{ id:executionId,event:'APPROVAL_REQUESTED',actor:'worker',created_at:now,detail:{ fixture:true } }]
  const user = { authenticated:true,username:'fixture-analyst',roles:['admin'],assets:[{ id:asset,adapter:real ? 'paynova' : 'simulation',event_source:'fixture-source',authorized:true }],csrf_token:'fixture-csrf' }
  await page.route('**/api/agent/**', async route => {
    const req = route.request(), url = new URL(req.url()), path = url.pathname.replace('/api/agent','')
    requests.push({ path,method:req.method(),body:req.postDataJSON(),headers:req.headers(),query:url.searchParams })
    const reply = (data,meta = {},code = 200) => route.fulfill({ status:code,json:{ data,meta:{ generated_at:now,...meta } } })
    const list = items => { const page = Number(url.searchParams.get('page') || 1), size = Number(url.searchParams.get('page_size') || 25); return reply({ items:items.slice((page-1)*size,page*size) },{ pagination:{ page,page_size:size,total_items:items.length,total_pages:Math.ceil(items.length/size) } }) }
    if (path === '/status') return reply({ enabled:true,authentication_configured:true,automatic_investigation:false,groq_configured:true })
    if (path === '/session') { if (req.method() === 'POST') authenticated = true; if (req.method() === 'DELETE') authenticated = false; return reply(authenticated ? user : { authenticated:false }) }
    if (!authenticated) return route.fulfill({ status:401,json:{ error:{ code:'AUTH_REQUIRED',message:'Analyst authentication required.' } } })
    if (failure) return route.fulfill({ status:503,json:{ error:{ code:'AGENT_UNAVAILABLE',message:'Agent storage unavailable.' } } })
    if (req.method() === 'POST' && nextError) { const error = nextError; nextError = null; return route.fulfill({ status:error.status,json:{ error:{ code:error.code,message:error.message } } }) }
    if (path.startsWith('/assets/')) return reply({ asset_id:asset,attributed_detection_ids:req.postDataJSON().detection_ids })
    if (path === '/investigations' && req.method() === 'POST') return reply(job)
    if (path === `/investigations/${jobId}/audit`) return list(events)
    if (path === `/investigations/${jobId}`) return reply({ investigation:job,decision:{ action:'REQUEST_BLOCK',result:{ analysis,policy,reasoning_provider:provider } },approval:approval(),audit:events,enforcement })
    if (path === `/response-requests/${approvalId}`) return reply(response())
    if (path === '/response-requests/summary') return reply({ needs_decision:status === 'PENDING' && !expired ? 1 : 0,approved_ready:status === 'APPROVED' && !expired ? 1 : 0,blocked:enforcement.enforced ? 1 : 0,rejected:status === 'REJECTED' ? 1 : 0,expired:expired || status === 'EXPIRED' ? 1 : 0,failed:execution?.status === 'FAILED' ? 1 : 0 })
    if (path === `/approvals/${approvalId}/approve` || path === `/approvals/${approvalId}/reject`) { status = path.endsWith('/approve') ? 'APPROVED' : 'REJECTED'; events.push({ id:`fixture-${status}`,event:status,actor:'fixture-analyst',created_at:now,detail:{ reason:req.postDataJSON().reason } }); return reply(approval()) }
    if (path === `/approvals/${approvalId}/execute`) {
      execution = makeReceipt(executionFailed)
      if (executionFailed) return reply(execution,{},502)
      status = 'EXECUTED'; enforcement = { ...enforcement,status:real ? 'BLOCK_APPLIED' : 'BLOCK_SIMULATED',enforced:real,simulated:!real,execution,verification:execution.detail.verification }
      return reply(execution)
    }
    let items = path === '/investigations' ? [job] : path === '/response-requests' ? [response()] : path === '/approvals' ? [approval()] : path === '/executions' && execution ? [execution] : path === '/audit' ? events : []
    if (empty) items = []
    if (url.searchParams.get('status')) items = items.filter(item => item.status === url.searchParams.get('status'))
    return list(items)
  })
  return { requests,job,user,response,failNext:error => { nextError = error },setStatus:value => { status = value },setEnforcement:value => { enforcement = { ...enforcement,...value } } }
}
