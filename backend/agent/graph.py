"""Real LangGraph, with a fenced durable checkpoint after every named step."""
from sqlalchemy import select,update
from backend.agent.state import InvestigationState
from backend.agent.storage import transaction,jobs,mapping,stamp
from backend.agent import tools,decisions
from backend.agent.service import save_decision

def build_graph(engine,config,job_id,owner,reasoner=None):
    from langgraph.graph import StateGraph,START,END
    from datetime import timedelta
    def read(fn,state):
        with transaction(engine,readonly=True) as c: return fn(c,state)
    def persist(state):
        with transaction(engine) as c:
            row=mapping(c,select(jobs).where(jobs.c.id==job_id).with_for_update())
            if row['owner']!=owner or row['lease_until']<=stamp(): raise RuntimeError('Worker lease lost.')
            save_decision(c,state,config)
        return {}
    def analyze(state):
        if not state.get('evidence'):
            # An explicit evidence-gap outcome, never a fabricated model result.
            return {'analysis':{'recommended_action':'ALERT','reasoning':'No authorized linked detections are available. Review asset attribution before making a security decision.',
                'supporting_detection_ids':[],'confidence':0,'uncertainty':'The incident cannot be substantiated for this asset from the available evidence.'},
                'reasoning_provider':{'name':'deterministic_evidence_guard','model':None}}
        result = decisions.validate_output((reasoner or decisions.analyze)(state,config),[r['id'] for r in state['evidence']])
        return {'analysis':result,'reasoning_provider':{'name':'injected_test_reasoner' if reasoner else 'groq','model':None if reasoner else config['model']}}
    functions={
        'receive_incident':lambda s:{'incident':read(lambda c,s:tools.get_incident(c,s['incident_id']),s)},
        'retrieve_evidence':lambda s:read(tools.evidence,s),
        'investigate_ip_history':lambda s:read(lambda c,s:tools.history(c,s,config),s),
        'check_enforcement_status':lambda s:read(tools.prior,s),
        'analyze_with_groq':analyze,
        'validate_policy':lambda s:{'policy':decisions.policy(s,config)},
        'choose_action':lambda s:{'action':decisions.choose(s)},
        'persist_decision':persist,
        'finish_or_wait_for_approval':lambda s:{},
    }
    graph=StateGraph(InvestigationState)
    def wrapper(name,fn):
        def step(state):
            if name in state.get('completed',[]): return {}
            result=fn(state); current={**state,**result,'completed':[*state.get('completed',[]),name]}
            with transaction(engine) as c:
                row=mapping(c,select(jobs).where(jobs.c.id==job_id).with_for_update())
                if row['owner']!=owner or row['lease_until']<=stamp(): raise RuntimeError('Worker lease lost.')
                c.execute(update(jobs).where(jobs.c.id==job_id).values(state=current,updated_at=stamp(),lease_until=stamp()+timedelta(seconds=120)))
            return result|{'completed':current['completed']}
        return step
    previous=START
    for name,fn in functions.items():
        graph.add_node(name,wrapper(name,fn)); graph.add_edge(previous,name); previous=name
    graph.add_edge(previous,END)
    return graph.compile()
