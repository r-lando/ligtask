import { useEffect, useState, type FormEvent, type ReactNode } from 'react'
import { ApiError, getCurrentUser, setAuthUser, signIn, signOut, type AuthUser } from '../services/api'
import Logo from './Logo'
import SignInLayout from './SignInLayout'
import AccountAgreementGate from './AccountAgreementGate'
import { createAccount, isSignupEnabled } from '../services/api'


export default function AuthGate({ children }: { children: (profile: ReactNode) => ReactNode }) {
  const [user, setUser] = useState<AuthUser | null>(null)
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [signupEnabled, setSignupEnabled] = useState(false)
  const [creatingAccount, setCreatingAccount] = useState(false)
  const [signupMessage, setSignupMessage] = useState('')

  useEffect(() => {
    let active = true
    isSignupEnabled().then(enabled => { if (active) setSignupEnabled(enabled) }, () => {})
    return () => { active = false }
  }, [])
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [error, setError] = useState('')
  const [sessionAttempt, setSessionAttempt] = useState(0)
  const [sessionUnavailable, setSessionUnavailable] = useState(false)

  useEffect(() => {
    let active = true
    const expired = () => { setAuthUser(null); setUser(null) }
    window.addEventListener('talged:session-expired', expired)
    getCurrentUser()
      .then((value) => {
        if (active) { setAuthUser(value); setUser(value) }
      })
      .catch((reason: unknown) => {
        if (active && (!(reason instanceof ApiError) || reason.status !== 401)) {
          setSessionUnavailable(true)
          setError(reason instanceof Error ? reason.message : 'Unable to check your session.')
        }
      })
      .finally(() => { if (active) setLoading(false) })
    return () => { active = false; window.removeEventListener('talged:session-expired', expired) }
  }, [sessionAttempt])

  async function login(event: FormEvent) {
    event.preventDefault()
    setBusy(true)
    setShowPassword(false)
    setError('')
    setSignupMessage('')
    try {
      if (creatingAccount) {
        const result = await createAccount(email, password)
        setPassword('')
        setCreatingAccount(false)
        setSignupMessage(result.message)
        return
      }
      const value = await signIn(email, password)
      setPassword('')
      setAuthUser(value)
      setUser(value)
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Unable to sign in.')
    } finally { setBusy(false) }
  }

  async function logout() {
    setBusy(true)
    setError('')
    try { await signOut(); setUser(null) }
    catch { setError('Unable to sign out. Please retry.') }
    finally { setBusy(false) }
  }

  if (loading) return <p style={{ padding: 32 }}>Checking your session…</p>
  if (user) return (
    <AccountAgreementGate key={user.id} onSignOut={logout} signingOut={busy} signOutError={error}>
      <a className="skip-link" href="#main-content">Skip to main content</a>
      {children(
        <details className="profile-menu" onKeyDown={event => {
          if (event.key === 'Escape' && event.currentTarget.open) {
            event.currentTarget.open = false
            event.currentTarget.querySelector('summary')?.focus()
          }
        }}>
          <summary aria-label="Account options">
            {user.email.split('@')[0].replace(/[^a-z0-9]/gi, '').slice(0, 2).toUpperCase() || 'AC'}
          </summary>
          <div className="profile-dropdown">
            <span>{user.email}</span>
            <button type="button" onClick={logout} disabled={busy}>{busy ? 'Signing out…' : 'Sign out'}</button>
            {error && <p role="alert">{error}</p>}
          </div>
        </details>,
      )}
    </AccountAgreementGate>
  )
  const fieldStyle = { display: 'block', width: '100%', marginTop: 8, marginBottom: 20, padding: 12, borderRadius: 8, border: '1px solid var(--border-strong)', color: 'var(--text-primary)', background: 'var(--bg-surface-2)' }
  return (
    <SignInLayout>
      <form className="sign-in-form" onSubmit={login}>
        <div className="sign-in-form-brand"><Logo /></div>
        <h1>{creatingAccount ? 'Create your account' : 'Welcome back'}</h1>
        <p className="sign-in-description">{creatingAccount ? 'Use a password with at least 12 characters and confirm your email to sign in.' : signupEnabled ? 'Sign in to continue to TALGED.' : 'Use the account provided by your administrator.'}</p>
        {signupMessage && <p className="sign-in-description" role="status">{signupMessage}</p>}
        <label htmlFor="email">Email</label>
        <div className="sign-in-field">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true"><rect x="3" y="5" width="18" height="14" rx="2" /><path d="m4 7 8 6 8-6" /></svg>
          <input id="email" type="email" placeholder="Enter your email address" autoComplete="username" required maxLength={320} value={email} onChange={(event) => setEmail(event.target.value)} style={fieldStyle} />
        </div>
        <label htmlFor="password">Password</label>
        <div className="password-field sign-in-field">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true"><rect x="5" y="10" width="14" height="11" rx="2" /><path d="M8 10V7a4 4 0 0 1 8 0v3m-4 4v3" /></svg>
          <input id="password" type={showPassword ? 'text' : 'password'} autoComplete={creatingAccount ? 'new-password' : 'current-password'} required minLength={creatingAccount ? 12 : undefined} maxLength={1024} value={password} onChange={(event) => setPassword(event.target.value)} style={{ ...fieldStyle, margin: 0, paddingRight: 56 }} />
          <button
            className="password-toggle"
            type="button"
            aria-label={showPassword ? 'Hide password' : 'Show password'}
            aria-controls="password"
            title={showPassword ? 'Hide password' : 'Show password'}
            onClick={() => setShowPassword(visible => !visible)}
          >
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z" />
              <circle cx="12" cy="12" r="3" />
              {showPassword && <path d="m3 3 18 18" />}
            </svg>
          </button>
        </div>
        {!creatingAccount && <div className="sign-in-recovery"><a href="/reset-password">Forgot password?</a></div>}
        {error && <p role="alert" style={{ color: '#a52236' }}>{error}</p>}
        {sessionUnavailable && <button type="button" onClick={() => { setError(''); setLoading(true); setSessionUnavailable(false); setSessionAttempt(value => value + 1) }} style={{ marginBottom: 16, padding: '10px 12px', color: 'var(--text-action)', border: '1px solid var(--border-strong)', borderRadius: 8, cursor: 'pointer' }}>Check connection again</button>}
        <button className="brand-primary" type="submit" disabled={busy} style={{ width: '100%', padding: 12, borderRadius: 8, border: 0, background: 'var(--accent-purple)', color: 'white', cursor: 'pointer' }}>
          {busy ? 'Please wait…' : creatingAccount ? 'Create account' : 'Sign in'}
          {!busy && <span className="sign-in-arrow" aria-hidden="true">→</span>}
        </button>
        <p className="sign-in-access">{signupEnabled ? (
          <button type="button" className="sign-in-mode" disabled={busy} onClick={() => {
            setCreatingAccount(value => !value)
            setPassword('')
            setShowPassword(false)
            setError('')
            setSignupMessage('')
          }}>{creatingAccount ? 'Back to sign in' : 'Create an account'}</button>
        ) : 'Need access? Contact your administrator.'}</p>
      </form>
    </SignInLayout>
  )
}
