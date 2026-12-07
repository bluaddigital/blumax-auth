"""Verify BluMax Core-issued JWTs.

Verification only. This package holds no private key and cannot mint a token —
that asymmetry is the reason Core signs with RS256 rather than a shared secret.

Exists as one package rather than a file copied per service because it already
was copied per service: OPD, IPD and Appointments each shipped a byte-identical
41-line security.py, none of them wired up. Three copies of dead code is what
drift looks like before it starts.
"""
__version__ = "0.9.0"  # keep equal to pyproject.toml [project].version

from blumax_auth.context import Actor, AuthContext, ModuleAccess
from blumax_auth.errors import (
    ActiveFacilityRequired,
    AuthError,
    Forbidden,
    InvalidToken,
    MissingCredentials,
    PatientSessionInactive,
    SessionCheckUnavailable,
    SessionRevocationUnavailable,
    TenantContextMissing,
    TenantMismatch,
)
from blumax_auth.fastapi import (
    Auth,
    PlatformAdminAuth,
    TenantAuth,
    TrustAnchor,
    configure,
    enforce_active_facility,
    install_error_handler,
    jwks_cache,
    require_active_facility,
    require_archetype,
    require_auth,
    require_platform_admin,
    require_role,
    require_tenant,
    reset,
    verifier,
    warm_jwks,
)
from blumax_auth.jwks import JwksCache
from blumax_auth.local_authz import (
    AccessLoader,
    LocalAuthorizer,
    decide_local,
    require_local_permission,
)
from blumax_auth.module_hook import (
    configure_module_authorizer,
    module_authorizer,
    reset_module_authorizer,
)
from blumax_auth.patient import (
    PATIENT_JWKS_PATH,
    PatientAuth,
    PatientAuthContext,
    PatientTokenVerifier,
    configure_patients,
    core_session_checker,
    patient_jwks_cache,
    require_patient,
    reset_patients,
)
from blumax_auth.permissions import (
    PermissionCheckUnavailable,
    aclose_permissions,
    check_permission,
    configure_permissions,
    require_permission,
    reset_permissions,
)
from blumax_auth.service_client import (
    AuthServiceTokenClient,
    ServiceTokenError,
    ServiceTokenRefused,
    ServiceTokenUnavailable,
)
from blumax_auth.session_revocation import (
    aclose_session_revocation,
    check_session_revocation,
    configure_session_revocation,
    reset_session_revocation,
    session_revocation_check,
)
from blumax_auth.verify import MultiIssuerTokenVerifier, TokenVerifier

__all__ = [
    "__version__",
    "AuthServiceTokenClient",
    "ServiceTokenError",
    "ServiceTokenRefused",
    "ServiceTokenUnavailable",
    "AccessLoader",
    "ActiveFacilityRequired",
    "Actor",
    "Auth",
    "PlatformAdminAuth",
    "AuthContext",
    "AuthError",
    "Forbidden",
    "InvalidToken",
    "JwksCache",
    "LocalAuthorizer",
    "ModuleAccess",
    "MissingCredentials",
    "MultiIssuerTokenVerifier",
    "PATIENT_JWKS_PATH",
    "PatientAuth",
    "PatientAuthContext",
    "PatientSessionInactive",
    "PatientTokenVerifier",
    "SessionCheckUnavailable",
    "SessionRevocationUnavailable",
    "PermissionCheckUnavailable",
    "TenantAuth",
    "TenantContextMissing",
    "TenantMismatch",
    "TokenVerifier",
    "TrustAnchor",
    "aclose_permissions",
    "aclose_session_revocation",
    "check_permission",
    "decide_local",
    "check_session_revocation",
    "configure",
    "configure_patients",
    "core_session_checker",
    "configure_permissions",
    "configure_session_revocation",
    "enforce_active_facility",
    "install_error_handler",
    "jwks_cache",
    "warm_jwks",
    "patient_jwks_cache",
    "require_active_facility",
    "require_auth",
    "require_local_permission",
    "configure_module_authorizer",
    "module_authorizer",
    "reset_module_authorizer",
    "require_archetype",
    "require_patient",
    "require_permission",
    "require_platform_admin",
    "require_role",
    "require_tenant",
    "reset",
    "reset_patients",
    "reset_permissions",
    "reset_session_revocation",
    "session_revocation_check",
    "verifier",
]
