"""No commands, remote targets or host-firewall access. Adapters are allowlisted."""
from abc import ABC, abstractmethod
from datetime import timedelta
from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from backend.agent.storage import blocks,stamp,mapping
from backend.agent.service import uid

def is_blocked(c,asset_id,target_ip):
    return bool(mapping(c,select(blocks.c.id).where(blocks.c.asset_id==asset_id,blocks.c.target_ip==target_ip,
        blocks.c.status=='ACTIVE',blocks.c.expires_at>stamp()).limit(1)))

def is_simulated(c,asset_id,target_ip):
    return bool(mapping(c,select(blocks.c.id).where(blocks.c.asset_id==asset_id,blocks.c.target_ip==target_ip,
        blocks.c.status=='BLOCK_SIMULATED',blocks.c.expires_at>stamp()).limit(1)))

class Adapter(ABC):
    @abstractmethod
    def apply(self,c,approval): pass
    @abstractmethod
    def verify(self,c,approval): pass
    @abstractmethod
    def revoke(self,c,asset_id,target_ip): pass
    def verify_removed(self,c,asset_id,target_ip): raise NotImplementedError('Adapter removal verification is required.')

class SimulationAdapter(Adapter):
    def apply(self,c,approval):
        c.execute(pg_insert(blocks).values(id=uid(),asset_id=approval['asset_id'],target_ip=approval['target_ip'],approval_id=approval['id'],
            status='BLOCK_SIMULATED',expires_at=stamp()+timedelta(seconds=approval['block_seconds']),updated_at=stamp())
            .on_conflict_do_update(index_elements=['asset_id','target_ip'],set_=dict(approval_id=approval['id'],status='BLOCK_SIMULATED',
                expires_at=stamp()+timedelta(seconds=approval['block_seconds']),updated_at=stamp())))
        return {'simulated':True,'enforced':False,'scope':approval['asset_id'],'mechanism':'simulation_state'}
    def verify(self,c,approval): return is_simulated(c,approval['asset_id'],approval['target_ip'])
    def revoke(self,c,asset_id,target_ip):
        c.execute(update(blocks).where(blocks.c.asset_id==asset_id,blocks.c.target_ip==target_ip,blocks.c.status=='BLOCK_SIMULATED').values(status='UNBLOCKED',updated_at=stamp()))
        return {'simulated':True,'enforced':False,'scope':asset_id}
    def verify_removed(self,c,asset_id,target_ip):
        removed=mapping(c,select(blocks.c.id).where(blocks.c.asset_id==asset_id,blocks.c.target_ip==target_ip,blocks.c.status=='UNBLOCKED'))
        return bool(removed) and not is_simulated(c,asset_id,target_ip)

class ApplicationBlocklistAdapter(Adapter):
    def apply(self,c,approval):
        c.execute(pg_insert(blocks).values(id=uid(),asset_id=approval['asset_id'],target_ip=approval['target_ip'],approval_id=approval['id'],
            status='ACTIVE',expires_at=stamp()+timedelta(seconds=approval['block_seconds']),updated_at=stamp())
            .on_conflict_do_update(index_elements=['asset_id','target_ip'],set_=dict(approval_id=approval['id'],status='ACTIVE',
                expires_at=stamp()+timedelta(seconds=approval['block_seconds']),updated_at=stamp())))
        return {'simulated':False,'enforced':True,'scope':approval['asset_id'],'mechanism':'local_application_blocklist'}
    def verify(self,c,approval): return is_blocked(c,approval['asset_id'],approval['target_ip'])
    def revoke(self,c,asset_id,target_ip):
        c.execute(update(blocks).where(blocks.c.asset_id==asset_id,blocks.c.target_ip==target_ip,blocks.c.status=='ACTIVE').values(status='UNBLOCKED',updated_at=stamp()))
        return {'simulated':False,'enforced':False}
    def verify_removed(self,c,asset_id,target_ip):
        removed=mapping(c,select(blocks.c.id).where(blocks.c.asset_id==asset_id,blocks.c.target_ip==target_ip,blocks.c.status=='UNBLOCKED'))
        return bool(removed) and not is_blocked(c,asset_id,target_ip)

class PayNovaAdapter(ApplicationBlocklistAdapter):
    """Shared durable predicate; HTTP verification follows the state commit."""
    def apply(self,c,approval):
        from backend.agent.paynova import CLIENT
        if approval['target_ip'] != CLIENT: raise ValueError('Only the dedicated PayNova demo peer is enforceable.')
        result = super().apply(c,approval)
        return dict(result, mechanism='paynova_request_gate', enforced=False)
    def revoke(self,c,asset_id,target_ip):
        from backend.agent.paynova import CLIENT
        if target_ip != CLIENT: raise ValueError('PayNova target is outside the authorized demo scope.')
        return super().revoke(c,asset_id,target_ip)

def configured_adapter(asset):
    if asset.get('authorized') is not True: raise ValueError('Adapter is not authorized.')
    if asset['adapter']=='simulation': return SimulationAdapter()
    if asset['adapter']=='application_blocklist' and asset.get('local_demo') is True: return ApplicationBlocklistAdapter()
    if asset['adapter']=='paynova':
        from backend.agent.paynova import validate_asset
        validate_asset(asset)
        return PayNovaAdapter()
    raise ValueError('Adapter is disabled. Future remote adapters require explicit implementation and authorization.')
