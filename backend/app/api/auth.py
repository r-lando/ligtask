import os

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field, SecretStr

from app.services.account_agreement import AGREEMENT_SECTIONS, AGREEMENT_VERSION
from app.services.database_service import agreement_accepted, record_agreement

from app.services.auth_service import (
    REFRESH_COOKIE, ACCESS_COOKIE, User, check_origin, clear_session,
    provider_request, require_user, set_session, email_has_access,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=320)
    password: SecretStr = Field(min_length=1, max_length=1024)


class SignupRequest(LoginRequest):
    password: SecretStr = Field(min_length=12, max_length=1024)


class AgreementAcceptance(BaseModel):
    version: str = Field(max_length=40)


@router.get("/agreement")
def get_agreement(response: Response, user: User = Depends(require_user)):
    response.headers["Cache-Control"] = "no-store"
    return {
        "version": AGREEMENT_VERSION,
        "sections": AGREEMENT_SECTIONS,
        "accepted": agreement_accepted(user.id, AGREEMENT_VERSION),
    }


@router.post("/agreement")
def accept_agreement(body: AgreementAcceptance, response: Response, user: User = Depends(require_user)):
    if body.version != AGREEMENT_VERSION:
        raise HTTPException(status_code=409, detail="The agreement has changed. Reload it before accepting.")
    record_agreement(user.id, body.version)
    response.headers["Cache-Control"] = "no-store"
    return {"accepted": True}


@router.get("/signup")
def signup_availability(response: Response):
    response.headers["Cache-Control"] = "no-store"
    return {"enabled": os.getenv("AUTH_SIGNUP_MODE") in {"open", "unp"}}


@router.post("/signup", status_code=202)
def signup(body: SignupRequest, request: Request, response: Response):
    check_origin(request)
    if os.getenv("AUTH_SIGNUP_MODE") not in {"open", "unp"}:
        raise HTTPException(status_code=403, detail="Account creation is managed by your administrator.")
    email = body.email.strip().lower()
    if not email_has_access(email):
        raise HTTPException(status_code=403, detail="Use your @unp.edu.ph email to create an account.")
    provider_request("POST", "signup", payload={"email": email, "password": body.password.get_secret_value()})
    response.headers["Cache-Control"] = "no-store"
    return {"message": "Check your email for a confirmation link, then return to sign in."}


@router.post("/login")
def login(body: LoginRequest, request: Request, response: Response):
    check_origin(request)
    session = provider_request("POST", "token?grant_type=password", payload={
        "email": body.email.strip(), "password": body.password.get_secret_value(),
    })
    return set_session(response, session)


@router.post("/refresh")
def refresh(request: Request, response: Response):
    check_origin(request)
    token = request.cookies.get(REFRESH_COOKIE)
    if not token:
        raise HTTPException(status_code=401, detail="Please sign in.")
    session = provider_request("POST", "token?grant_type=refresh_token", payload={"refresh_token": token})
    return set_session(response, session)


@router.get("/me")
def me(response: Response, user: User = Depends(require_user)):
    response.headers["Cache-Control"] = "no-store"
    return {"id": user.id, "email": user.email}


@router.post("/logout")
def logout(request: Request, response: Response):
    check_origin(request)
    token = request.cookies.get(ACCESS_COOKIE)
    try:
        if token:
            provider_request("POST", "logout?scope=local", token=token)
    except HTTPException:
        # Local cookies must still be cleared if a session has already expired.
        pass
    clear_session(response)
    return {"status": "signed_out"}
