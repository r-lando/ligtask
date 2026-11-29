import type { ReactNode } from 'react'
import Logo from './Logo'

export default function SignInLayout({ children }: { children: ReactNode }) {
  return (
    <main className="auth-page sign-in-page">
      <div className="sign-in-shell">
        <section className="sign-in-brand">
          <Logo />
          <div className="sign-in-intro">
            <h2>Review your code.<br /><span>Know what to check.</span></h2>
            <p>Scan a GitHub repository or ZIP archive for potential security issues and review the evidence in one report.</p>
          </div>
          <ul className="sign-in-capabilities">
            {[
              ['Source code scanning', 'Flag potentially unsafe code patterns.', 'm8 6-6 6 6 6m8-12 6 6-6 6m-2-14-4 16'],
              ['Dependency checks', 'Match packages against published advisories.', 'm12 3 9 5v8l-9 5-9-5V8l9-5Zm-9 5 9 5 9-5m-9 5v8'],
              ['Unified report', 'Review findings, evidence, and next steps.', 'M6 3h8l4 4v14H6zM14 3v5h4M9 12h6m-6 4h6'],
            ].map(([title, description, path]) => (
              <li key={title}>
                <span className="sign-in-capability-icon" aria-hidden="true">
                  <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round"><path d={path} /></svg>
                </span>
                <div><strong>{title}</strong><span>{description}</span></div>
              </li>
            ))}
          </ul>
        </section>
      <div className="sign-in-access-panel">
        {children}
        <div className="sign-in-client-credit">
          <img src="/brand/ccit.png" alt="" width="32" height="32" />
          <span>Developed for <strong>UNP CCIT</strong></span>
        </div>
      </div>
      </div>
    </main>
  )
}
