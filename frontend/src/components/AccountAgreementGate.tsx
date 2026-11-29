import { useEffect, useState, type FormEvent, type ReactNode } from 'react'
import { acceptAccountAgreement, ApiError, getAccountAgreement, type AccountAgreement } from '../services/api'
import Logo from './Logo'

export default function AccountAgreementGate({ children, onSignOut, signingOut, signOutError }: {
  children: ReactNode
  onSignOut: () => Promise<void>
  signingOut: boolean
  signOutError: string
}) {
  const [agreement, setAgreement] = useState<AccountAgreement | null>(null)
  const [checked, setChecked] = useState(false)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [attempt, setAttempt] = useState(0)

  useEffect(() => {
    const controller = new AbortController()
    getAccountAgreement(controller.signal).then(setAgreement, (reason: unknown) => {
      if (!controller.signal.aborted) {
        setError(reason instanceof Error ? reason.message : 'Unable to load the agreement.')
      }
    })
    return () => controller.abort()
  }, [attempt])

  function reload() {
    setAgreement(null)
    setChecked(false)
    setError('')
    setAttempt(value => value + 1)
  }

  async function accept(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!agreement || !checked || saving || signingOut) return
    setSaving(true)
    setError('')
    try {
      await acceptAccountAgreement(agreement.version)
      setAgreement({ ...agreement, accepted: true })
    } catch (reason) {
      if (reason instanceof ApiError && reason.status === 409) {
        reload()
      } else {
        setError(reason instanceof Error ? reason.message : 'Unable to save your agreement.')
      }
    } finally {
      setSaving(false)
    }
  }

  if (agreement?.accepted) return <div>{children}</div>

  return (
    <main className="account-agreement-page">
      <form className="sign-in-form account-agreement" onSubmit={accept} aria-labelledby="agreement-title">
        <Logo />
        <h1 id="agreement-title">Terms of use and privacy notice</h1>
        {agreement ? (
          <>
            <p className="sign-in-description">Review these terms before using TALGED.</p>
            {agreement.sections.map(section => (
              <section key={section.title}>
                <h2>{section.title}</h2>
                <p>{section.text}</p>
              </section>
            ))}
            <label className="account-agreement-check">
              <input type="checkbox" required checked={checked} disabled={saving || signingOut}
                onChange={event => setChecked(event.target.checked)} />
              I agree to the terms of use and acknowledge the privacy notice.
            </label>
          </>
        ) : !error && <p role="status">Loading the agreement…</p>}
        {(error || signOutError) && <p role="alert">{error || signOutError}</p>}
        <div className="account-agreement-actions">
          {agreement && <button className="brand-primary" type="submit" disabled={!checked || saving || signingOut}>
            {saving ? 'Saving…' : 'Agree and continue'}
          </button>}
          {!agreement && error && <button className="sign-in-mode" type="button" onClick={reload}>Try again</button>}
          <button className="sign-in-mode" type="button" disabled={saving || signingOut} onClick={() => void onSignOut()}>
            {signingOut ? 'Signing out…' : 'Sign out'}
          </button>
        </div>
      </form>
    </main>
  )
}
