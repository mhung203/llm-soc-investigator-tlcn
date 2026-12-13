"""Shared sanitized error protocol; shared by client and application."""
class InvestigationLLMError(RuntimeError):
    """Sanitized failure; code is safe to report without response contents."""

    def __init__(self, code, *, api_error=None):
        self.code = code
        self.api_error = api_error or {}
        super().__init__(code)


