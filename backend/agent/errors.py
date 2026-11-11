"""Safe stage-specific failures, with no provider bodies or telemetry in logs."""
class InvestigationFailure(ValueError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def report(error, completed):
    name = type(error).__name__
    http_status = getattr(error,'status_code',None)
    code = error.code if isinstance(error,InvestigationFailure) else None
    if not code:
        code = {'RateLimitError': 'GROQ_RATE_LIMITED', 'APITimeoutError': 'GROQ_TIMEOUT',
                'APIConnectionError': 'GROQ_UNREACHABLE', 'AuthenticationError': 'GROQ_AUTHENTICATION_FAILED',
                'BadRequestError': 'GROQ_REQUEST_REJECTED', 'PermissionDeniedError': 'GROQ_PERMISSION_DENIED'}.get(name)
    if not code and type(http_status) is int:
        code = 'GROQ_REQUEST_TOO_LARGE' if http_status==413 else 'GROQ_SERVICE_UNAVAILABLE'
    if not code:
        code = 'MODEL_OUTPUT_INVALID' if isinstance(error, ValueError) and 'check_enforcement_status' in completed else 'INVESTIGATION_FAILED'
    messages = {
        'GROQ_RATE_LIMITED': 'Groq rate limit reached. Retry later within the investigation retry budget.',
        'GROQ_TIMEOUT': 'Groq timed out. No response was authorized.',
        'GROQ_UNREACHABLE': 'Cannot reach Groq. Check connectivity before retrying.',
        'GROQ_AUTHENTICATION_FAILED': 'Groq rejected its server credential. Check the configured key.',
        'GROQ_REQUEST_REJECTED': 'Groq rejected the structured request. Check model/schema compatibility.',
        'GROQ_PERMISSION_DENIED': 'Groq access is not permitted by the provider.',
        'GROQ_REQUEST_TOO_LARGE': 'Groq rejected the request size/token budget. Narrow evidence or lower the configured completion budget.',
        'GROQ_SERVICE_UNAVAILABLE': 'Groq returned an HTTP failure. No response was authorized; check the provider status before retrying.',
        'GROQ_NOT_CONFIGURED': 'Groq credentials or evidence-transfer authorization are unavailable.',
        'MODEL_OUTPUT_INCOMPLETE': 'Groq did not finish its structured assessment. Review the completion budget and retry.',
        'MODEL_OUTPUT_INVALID': 'The assessment failed strict schema or evidence-citation validation. No response was authorized.',
        'EVIDENCE_INPUT_TOO_LARGE': 'Authorized evidence exceeds the bounded model input budget. Narrow the investigation.',
    }
    stages = ['receive_incident','retrieve_evidence','investigate_ip_history','check_enforcement_status','analyze_with_groq','validate_policy','choose_action','persist_decision','finish_or_wait_for_approval']
    return {'code':code, 'type':name, 'http_status':http_status if type(http_status) is int else None,
            'stage':next((x for x in stages if x not in completed),None),
            'message':messages.get(code,'Investigation stopped safely; no response was authorized.')}
