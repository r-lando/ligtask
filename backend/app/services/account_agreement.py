from fastapi import Depends, HTTPException

from app.services.auth_service import User, require_user
from app.services.database_service import agreement_accepted


# Bump the version whenever the agreement text changes.
AGREEMENT_VERSION = "1"
AGREEMENT_SECTIONS = [
    {
        "title": "Use TALGED with permission",
        "text": "Submit only repositories you own or have permission to assess. For private GitHub repositories, use a token with read access limited to the selected repository.",
    },
    {
        "title": "How TALGED processes your data",
        "text": "Supabase handles sign-in. TALGED uses your account ID to link saved reports and agreement acceptance to your account. Repository copies are processed temporarily and deleted after assessment. Saved reports may include repository details and short flagged code snippets. For supported dependency checks, TALGED sends package names and versions to OSV.",
    },
    {
        "title": "Review findings before acting",
        "text": "TALGED flags potential security issues. Review the evidence and test any suggested changes before applying them. Keep exported reports private unless you have permission to share them.",
    },
]


def require_agreement(user: User = Depends(require_user)):
    if not agreement_accepted(user.id, AGREEMENT_VERSION):
        raise HTTPException(status_code=403, detail="Accept the TALGED agreement before using assessments.")
