import HistoryScreen from './pages/HistoryScreen'
import AssessmentResultsScreen from './pages/AssessmentResultsScreen'
import { useState, useEffect, useRef, type ReactNode } from 'react'
import Sidebar, { type Screen } from './components/Sidebar'
import type { AssessmentCheckCategory, AssessmentDetail, AssessmentFinding, AssessmentHistoryItem } from './types/assessment'
import RealFindingDetailScreen from './pages/FindingDetailScreen'
import {
  assessGitHubRepository,
  uploadRepository,
  getAssessments,
  getAssessment,
  getPendingJob,
  getScannerHealth,
  waitForAssessment,
  type AssessmentJob,
} from './services/api'

type AssessmentInput =
  | {
      type: 'GITHUB'
      repositoryUrl: string
      token?: string
      requiresToken?: boolean
    }
  | {
      type: 'ZIP'
      file: File
    }
// ─── Shared Components ────────────────────────────────────────────────────────

interface ButtonProps {
  children: React.ReactNode
  onClick?: () => void
  variant?: 'primary' | 'secondary' | 'ghost'
  size?: 'sm' | 'md' | 'lg'
  style?: React.CSSProperties
  disabled?: boolean
}

function Button({ children, onClick, variant = 'primary', size = 'md', style: extraStyle, disabled }: ButtonProps) {
  const [hover, setHover] = useState(false)

  const base: React.CSSProperties = {
    display: 'inline-flex', alignItems: 'center', justifyContent: 'center', gap: 8,
    border: 'none', cursor: disabled ? 'not-allowed' : 'pointer',
    fontFamily: 'inherit', fontWeight: 600,
    borderRadius: size === 'lg' ? 12 : 8,
    transition: 'all 0.15s',
    opacity: disabled ? 0.5 : 1,
    padding: size === 'lg' ? '14px 28px' : size === 'sm' ? '6px 12px' : '10px 18px',
    fontSize: size === 'lg' ? 15 : size === 'sm' ? 12 : 13,
  }

  const variants: Record<string, React.CSSProperties> = {
    primary: {
      background: hover ? 'var(--accent-purple-light)' : 'var(--accent-purple)',
      color: '#fff',
    },
    secondary: {
      background: hover ? 'var(--bg-surface-3)' : 'var(--bg-surface-2)',
      color: '#20182e',
      border: '1px solid var(--border-strong)',
    },
    ghost: {
      background: 'transparent',
      color: hover ? '#6534b6' : '#5f556e',
    },
  }

  return (
    <button
      onClick={onClick}
      disabled={disabled}
      onMouseEnter={() => setHover(true)}
      onMouseLeave={() => setHover(false)}
      style={{ ...base, ...variants[variant], ...extraStyle }}
    >
      {children}
    </button>
  )
}

function Card({ children, style }: { children: React.ReactNode; style?: React.CSSProperties }) {
  return (
    <div style={{
      background: 'var(--bg-surface)',
      border: '1px solid var(--border)',
      borderRadius: 14,
      ...style,
    }}>
      {children}
    </div>
  )
}


function CheckIcon({ checked = true }: { checked?: boolean }) {
  return (
    <div style={{
      width: 18, height: 18, borderRadius: '50%',
      background: checked ? 'rgba(34,197,94,0.15)' : 'var(--bg-surface-3)',
      border: checked ? '1px solid rgba(34,197,94,0.3)' : '1px solid var(--border)',
      display: 'flex', alignItems: 'center', justifyContent: 'center',
      flexShrink: 0,
    }}>
      {checked && (
        <svg width="10" height="10" viewBox="0 0 10 10" fill="none">
          <path d="M2 5L4 7L8 3" stroke="#206944" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      )}
    </div>
  )
}

// ─── Screen 1: Home ──────────────────────────────────────────────────────────

function HomeScreen({ navigate, openAssessment }: { navigate: (s: Screen) => void; openAssessment: (id: string) => void }) {
  const [history, setHistory] = useState<AssessmentHistoryItem[] | null>(null)
  const [failed, setFailed] = useState(false)
  const [attempt, setAttempt] = useState(0)

  useEffect(() => {
    let active = true
    getAssessments().then(
      data => { if (active) setHistory(data.assessments) },
      () => { if (active) setFailed(true) },
    )
    return () => { active = false }
  }, [attempt])

  const latest = history?.[0]
  const recent = history?.slice(1, 5) ?? []
  const severityCounts = (['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'UNKNOWN'] as const)
    .map(severity => ({ severity, count: latest?.severity_summary?.[severity] ?? 0 }))
    .filter(({ count }) => count > 0)
  const dateLabel = (scan: AssessmentHistoryItem) =>
    new Date(scan.completed_at ?? scan.created_at).toLocaleDateString(undefined, {
      month: 'short', day: 'numeric', year: 'numeric',
    })

  return (
    <div className="home-layout">
      <section className="workspace-intro">
        <div className="workspace-intro-copy">
          <h1>Repository assessments</h1>
          <p>Scan a GitHub repository or upload a ZIP to review potential security issues.</p>
          <div className="workspace-actions">
            <Button onClick={() => navigate('repo')}>New assessment</Button>
            <Button variant="secondary" onClick={() => navigate('history')}>Scan history</Button>
          </div>
        </div>
        <div className="workspace-art" aria-hidden="true">
          <svg viewBox="0 0 280 174" fill="none" focusable="false">
            <rect x="45" y="29" width="172" height="119" rx="14" fill="#d3c6f8" transform="rotate(-7 45 29)" />
            <rect x="34" y="34" width="177" height="118" rx="14" fill="#fcfaff" stroke="#b8a6df" />
            <path d="M35 61h175" stroke="#ded3f4" />
            <circle cx="49" cy="48" r="3" fill="#7746d2" /><circle cx="60" cy="48" r="3" fill="#ac91df" /><circle cx="71" cy="48" r="3" fill="#d5c4f1" />
            <path d="m73 82-12 10 12 10m28-20 12 10-12 10m-9-23-10 26" stroke="#6836c6" strokeWidth="4" strokeLinecap="round" strokeLinejoin="round" />
            <path d="M127 84h53m-53 13h37M61 121h91m-91 12h65" stroke="#d2c1ed" strokeWidth="5" strokeLinecap="round" />
            <circle cx="200" cy="107" r="31" fill="#eae0fd" stroke="#6335be" strokeWidth="6" />
            <path d="m222 130 21 21" stroke="#6335be" strokeWidth="10" strokeLinecap="round" />
            <path d="M187 98h26m-26 9h26m-26 9h16" stroke="#9272d1" strokeWidth="3" strokeLinecap="round" />
          </svg>
        </div>
      </section>
      {latest ? (
        <section className="workspace-latest" aria-labelledby="latest-assessment-title">
          <div>
            <h2 id="latest-assessment-title">Latest assessment</h2>
            <p className="workspace-repository">{latest.repository_name}</p>
            <p className="workspace-meta">{dateLabel(latest)} · {latest.status} · {latest.input_type === 'GITHUB' ? 'GitHub' : 'ZIP upload'}</p>
            <Button onClick={() => openAssessment(latest.assessment_id)}>Open report</Button>
          </div>
          <dl className="workspace-counts">
            <div><dt>Total findings</dt><dd>{latest.consolidated_findings_count.toLocaleString()}</dd></div>
            <div className="workspace-critical"><dt>Critical</dt><dd>{latest.severity_summary?.CRITICAL ?? 0}</dd></div>
            <div className="workspace-high"><dt>High</dt><dd>{latest.severity_summary?.HIGH ?? 0}</dd></div>
            <div><dt>Files assessed</dt><dd>{latest.total_files.toLocaleString()}</dd></div>
          </dl>
          {severityCounts.length > 0 && (
            <div className="workspace-severity">
              <h3>Findings by severity</h3>
              <div className="workspace-severity-bar" aria-hidden="true">
                {severityCounts.map(({ severity, count }) => (
                  <span key={severity} data-severity={severity} style={{ flexGrow: count }} />
                ))}
              </div>
              <ul>
                {severityCounts.map(({ severity, count }) => (
                  <li key={severity} data-severity={severity}><strong>{count}</strong> {severity.toLowerCase()}</li>
                ))}
              </ul>
            </div>
          )}
        </section>
      ) : (
        <section className="workspace-latest" aria-label="Assessment history">
          <div>
            <h2>{failed ? 'Assessment history unavailable' : history ? 'Run your first assessment' : 'Loading assessment history'}</h2>
            <p className="workspace-meta" role="status">
              {failed ? 'Try loading your saved assessments again.' : history ? 'Submit a GitHub repository or upload a ZIP to start.' : 'Checking for saved assessments…'}
            </p>
            {failed ? <Button onClick={() => { setFailed(false); setAttempt(value => value + 1) }}>Try again</Button>
              : history && <Button onClick={() => navigate('repo')}>Start a scan</Button>}
          </div>
        </section>
      )}
      {recent.length > 0 && (
        <section className="workspace-recent" aria-labelledby="recent-assessments-title">
          <div className="workspace-recent-heading">
            <h2 id="recent-assessments-title">Recent assessments</h2>
          </div>
          <ul>
            {recent.map(scan => (
              <li key={scan.assessment_id}>
                <button type="button" onClick={() => openAssessment(scan.assessment_id)}>
                  <span className="workspace-recent-source" aria-hidden="true">{scan.input_type === 'GITHUB' ? 'Git' : 'ZIP'}</span>
                  <span className="workspace-recent-entry"><strong>{scan.repository_name}</strong><span>{dateLabel(scan)} · {scan.status}</span></span>
                  <span className="workspace-finding-count">{scan.consolidated_findings_count} {scan.consolidated_findings_count === 1 ? 'finding' : 'findings'}</span>
                </button>
              </li>
            ))}
          </ul>
        </section>
      )}
      <section className="workspace-coverage" aria-labelledby="workspace-coverage-title">
        <h2 id="workspace-coverage-title">What TALGED checks</h2>
        <dl>
          <div><dt><CoverageIcon kind="code" />Source code</dt><dd>Potentially unsafe patterns in supported code.</dd></div>
          <div><dt><CoverageIcon kind="package" />Dependencies</dt><dd>Known advisories for packages in supported npm lockfiles.</dd></div>
          <div><dt><CoverageIcon kind="key" />Secrets</dt><dd>Patterns that resemble credentials or private keys.</dd></div>
          <div><dt><CoverageIcon kind="settings" />Configuration</dt><dd>Unsafe settings in supported configuration files.</dd></div>
        </dl>
      </section>
      <section className="workspace-languages" aria-labelledby="workspace-languages-title">
        <div>
          <h2 id="workspace-languages-title">Supported languages</h2>
          <p>Languages covered by TALGED’s bundled source code rules.</p>
        </div>
        <ul className="language-grid">
          <li><span className="language-icon language-js"><img src="/brand/languages/javascript.svg" alt="" width="24" height="24" /></span>JavaScript</li>
          <li><span className="language-icon language-ts"><img src="/brand/languages/typescript.svg" alt="" width="24" height="24" /></span>TypeScript</li>
          <li><span className="language-icon language-py"><img src="/brand/languages/python.svg" alt="" width="24" height="24" /></span>Python</li>
          <li><span className="language-icon language-php"><img src="/brand/languages/php.svg" alt="" width="28" height="24" /></span>PHP</li>
        </ul>
      </section>
    </div>
  )
}

function CoverageIcon({ kind }: { kind: 'code' | 'package' | 'key' | 'settings' }) {
  const paths = {
    code: 'm8 6-6 6 6 6m8-12 6 6-6 6m-2-14-4 16',
    package: 'm12 3 9 5v8l-9 5-9-5V8l9-5Zm-9 5 9 5 9-5m-9 5v8M7.5 5.5l9 5',
    key: 'M14.5 13.5a5 5 0 1 0-4-4L3 17v4h4v-3h3l4.5-4.5ZM17 7h.01',
    settings: 'M4 6h5m4 0h7M9 3v6M4 12h10m4 0h2m-6-3v6M4 18h3m4 0h9M7 15v6',
  }
  return <span className="coverage-icon" aria-hidden="true"><svg viewBox="0 0 24 24" width="19" height="19" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" focusable="false"><path d={paths[kind]} /></svg></span>
}

// ─── Screen 1.5: About & Privacy ─────────────────────────────────────────────

function AboutScreen({ navigate }: { navigate: (s: Screen) => void }) {
  const aboutItems = [
    {
      title: 'How It Works',
      desc: 'Submit a GitHub repository or a ZIP archive. TALGED runs rule-based static analysis against the source code, dependencies, files, and configuration files, then reports findings by severity.',
    },
    {
      title: 'Assessment Mechanisms',
      desc: 'Source code analysis, dependency assessment (via CVSS risk correlation), secret detection, and configuration assessment are all applied to each repository.',
    },
    {
      title: 'Data Handling',
      desc: 'Repository contents are processed temporarily and automatically deleted after assessment. TALGED is a privacy-preserving, repository-aware security assessment platform.',
    },
  ]

  return (
    <div style={{ flex: 1, padding: 'var(--page-padding, 48px 56px)', overflowY: 'auto' }}>
      <div style={{ maxWidth: 720 }}>
        <h1 style={{
          fontSize: 28, fontWeight: 800, color: '#20182e',
          margin: '0 0 6px', letterSpacing: '-0.03em',
        }}>
          About
        </h1>
        <p style={{ fontSize: 13, color: 'var(--text-muted)', lineHeight: 1.7, margin: '0 0 32px' }}>
          TALGED is a security assessment platform for web application repositories,
          built around rule-based static code analysis.
        </p>

        {aboutItems.map((item) => (
          <Card key={item.title} style={{ padding: 24, marginBottom: 16 }}>
            <div style={{ fontSize: 13, fontWeight: 700, color: '#20182e', marginBottom: 8 }}>
              {item.title}
            </div>
            <div style={{ fontSize: 13, color: '#554c65', lineHeight: 1.7 }}>
              {item.desc}
            </div>
          </Card>
        ))}

        <Button onClick={() => navigate('home')} style={{ alignSelf: 'flex-start' }}>
          Back to Home
        </Button>
      </div>
    </div>
  )
}

function PrivacyScreen({ navigate }: { navigate: (s: Screen) => void }) {
  const privacyItems = [
    {
      title: 'Temporary Processing',
      desc: 'TALGED processes repositories temporarily to run assessments.',
    },
    {
      title: 'Automatic Deletion',
      desc: 'Source code and temporary archives are automatically deleted after the assessment completes.',
    },
    {
      title: 'Saved Reports',
      desc: 'Saved reports include findings and guidance on what to change.',
    },
    {
      title: 'Repository access',
      desc: 'Private GitHub repositories require a fine-grained token with read access to the selected repository.',
    },
  ]

  return (
    <div style={{ flex: 1, padding: 'var(--page-padding, 48px 56px)', overflowY: 'auto' }}>
      <div style={{ maxWidth: 720 }}>
        <h1 style={{
          fontSize: 28, fontWeight: 800, color: '#20182e',
          margin: '0 0 6px', letterSpacing: '-0.03em',
        }}>
          Privacy
        </h1>
        <p style={{ fontSize: 13, color: 'var(--text-muted)', lineHeight: 1.7, margin: '0 0 32px' }}>
          Your code stays yours. Here is how TALGED protects it.
        </p>

        {privacyItems.map((item) => (
          <Card key={item.title} style={{ padding: 24, marginBottom: 16 }}>
            <div style={{ fontSize: 13, fontWeight: 700, color: '#20182e', marginBottom: 8 }}>
              {item.title}
            </div>
            <div style={{ fontSize: 13, color: '#554c65', lineHeight: 1.7 }}>
              {item.desc}
            </div>
          </Card>
        ))}

        <Button onClick={() => navigate('home')} style={{ alignSelf: 'flex-start' }}>
          Back to Home
        </Button>
      </div>
    </div>
  )
}

// ─── Screen 2: Repository Submission ─────────────────────────────────────────

function RepositoryScreen({
  navigate,
  onSelectInput,
  privateRetryUrl,
}: {
  navigate: (s: Screen) => void
  onSelectInput: (input: AssessmentInput) => void
  privateRetryUrl: string | null
}) {
  const [repoUrl, setRepoUrl] = useState(privateRetryUrl ?? '')
  const [githubToken, setGithubToken] = useState('')
  const [selectedFile, setSelectedFile] = useState<File | null>(null)
  const [dragging, setDragging] = useState(false)
  const [error, setError] = useState('')
  const fileInputRef = useRef<HTMLInputElement | null>(null)

  const selectZipFile = (file: File) => {
    setError('')

    if (!file.name.toLowerCase().endsWith('.zip')) {
      setSelectedFile(null)
      setError('Please select a ZIP repository archive.')
      return
    }

    const maxSize = 50 * 1024 * 1024

    if (file.size > maxSize) {
      setSelectedFile(null)
      setError('ZIP file must not exceed 50 MB.')
      return
    }

    setSelectedFile(file)
    setRepoUrl('')
  }

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault()
    setDragging(false)

    const file = e.dataTransfer.files?.[0]

    if (file) {
      selectZipFile(file)
    }
  }

  const handleGitHubChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    setRepoUrl(e.target.value)
    setSelectedFile(null)
    setError('')
  }

  const handleNext = () => {
    const trimmedUrl = repoUrl.trim()

    if (selectedFile) {
      onSelectInput({
        type: 'ZIP',
        file: selectedFile,
      })
      navigate('config')
      return
    }

    if (trimmedUrl) {
      if (trimmedUrl === privateRetryUrl && !githubToken.trim()) {
        setError('Enter a GitHub token to retry this private repository assessment.')
        return
      }
      try {
        const parsed = new URL(trimmedUrl)

        if (
          parsed.protocol !== 'https:' ||
          parsed.hostname !== 'github.com'
        ) {
          setError('Enter a valid GitHub repository URL.')
          return
        }

        const parts = parsed.pathname
          .replace(/\/+$/, '')
          .split('/')
          .filter(Boolean)

        if (
          parts.length !== 2 ||
          parsed.search ||
          parsed.hash
        ) {
          setError(
            'Use a repository URL such as https://github.com/owner/repository.',
          )
          return
        }
      } catch {
        setError('Enter a valid GitHub repository URL.')
        return
      }

      onSelectInput({
        type: 'GITHUB',
        repositoryUrl: trimmedUrl,
        token: githubToken.trim() || undefined,
      })
      navigate('config')
      return
    }

    setError(
      'Enter a GitHub repository URL or select a ZIP file.',
    )
  }

  return (
    <div style={{ flex: 1, padding: 'var(--page-padding, 40px 48px)', overflowY: 'auto' }}>
      <div style={{ maxWidth: 640, margin: '0 auto' }}>
        <button
          onClick={() => navigate('home')}
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: 6,
            background: 'none',
            border: 'none',
            cursor: 'pointer',
            color: 'var(--text-muted)',
            fontSize: 13,
            marginBottom: 24,
            padding: 0,
          }}
        >
          <svg
            width="14"
            height="14"
            viewBox="0 0 14 14"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.5"
            strokeLinecap="round"
          >
            <path d="M9 2L4 7l5 5" />
          </svg>
          Home
        </button>

        <h1
          style={{
            fontSize: 24,
            fontWeight: 700,
            color: '#20182e',
            margin: '0 0 6px',
          }}
        >
          Submit Repository
        </h1>

        <p
          style={{
            fontSize: 13,
            color: 'var(--text-muted)',
            margin: '0 0 36px',
          }}
        >
          Submit a GitHub repository or upload a ZIP archive to begin the
          security assessment.
        </p>

        <Card style={{ padding: 28, marginBottom: 16 }}>
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: 10,
              marginBottom: 18,
            }}
          >
            <svg width="18" height="18" viewBox="0 0 18 18" fill="none">
              <circle cx="9" cy="9" r="8" fill="#24292e" stroke="#30363d" />
              <path
                d="M9 4.5A4.5 4.5 0 0 0 9 13.5a4.5 4.5 0 0 0 0-9z"
                fill="white"
              />
            </svg>

            <span
              style={{
                fontSize: 13,
                fontWeight: 600,
                color: '#20182e',
              }}
            >
              Option 1: GitHub Repository
            </span>
          </div>

          <label htmlFor="repository-url" className="field-label">GitHub repository URL</label>
          <input
            id="repository-url"
            type="url"
            placeholder="https://github.com/username/repository"
            value={repoUrl}
            onChange={handleGitHubChange}
            style={{
              width: '100%',
              padding: '10px 14px',
              background: 'var(--bg-surface-2)',
              border: '1px solid var(--border-strong)',
              borderRadius: 8,
              color: '#20182e',
              fontSize: 13,
              fontFamily: "'JetBrains Mono', monospace",
              boxSizing: 'border-box',
            }}
          />

          <p
            style={{
              margin: '8px 0 0',
              fontSize: 12,
              color: 'var(--text-muted)',
            }}
          >
            Private repositories require a fine-grained token scoped to the selected repository with Contents set to read-only.
          </p>
          <label htmlFor="github-token" className="field-label" style={{ marginTop: 16 }}>GitHub token (private repositories)</label>
          <input id="github-token" type="password" autoComplete="off" spellCheck={false}
            maxLength={266} aria-describedby="github-token-note" value={githubToken}
            onChange={event => setGithubToken(event.target.value)}
            style={{ width: '100%', padding: '10px 14px', border: '1px solid var(--border-strong)', borderRadius: 8, background: 'var(--bg-surface-2)' }} />
          <p id="github-token-note" className="chart-caption" style={{ marginTop: 8 }}>
            Use a short-lived token. TALGED uses it for the download only. Supported dependency checks send package names and versions to OSV. The report is saved to your account.
          </p>
        </Card>

        <div
          style={{
            textAlign: 'center',
            fontSize: 12,
            color: '#475569',
            margin: '10px 0',
            fontWeight: 600,
          }}
        >
          OR
        </div>

        <Card style={{ padding: 28, marginBottom: 16 }}>
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: 10,
              marginBottom: 18,
            }}
          >
            <svg
              width="18"
              height="18"
              viewBox="0 0 18 18"
              fill="none"
              stroke="#5f556e"
              strokeWidth="1.5"
            >
              <path
                d="M9 2v9M5 7l4 4 4-4"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
              <path
                d="M3 13v2a1 1 0 0 0 1 1h10a1 1 0 0 0 1-1v-2"
                strokeLinecap="round"
              />
            </svg>

            <span
              style={{
                fontSize: 13,
                fontWeight: 600,
                color: '#20182e',
              }}
            >
              Option 2: Upload Repository (ZIP)
            </span>
          </div>

          <input
            ref={fileInputRef}
            type="file"
            accept=".zip,application/zip"
            style={{ display: 'none' }}
            onChange={(e) => {
              const file = e.target.files?.[0]
              if (file) {
                selectZipFile(file)
              }
            }}
          />

          <div
            role="button"
            tabIndex={0}
            aria-label={selectedFile ? 'Replace repository ZIP file' : 'Choose repository ZIP file'}
            onKeyDown={(event) => {
              if (event.key === 'Enter' || event.key === ' ') {
                event.preventDefault()
                fileInputRef.current?.click()
              }
            }}
            onClick={() => fileInputRef.current?.click()}
            onDragOver={(e) => {
              e.preventDefault()
              setDragging(true)
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={handleDrop}
            style={{
              border: `2px dashed ${
                dragging
                  ? '#7c3aed'
                  : selectedFile
                    ? '#206944'
                    : 'var(--border-strong)'
              }`,
              borderRadius: 10,
              padding: '36px 24px',
              display: 'flex',
              flexDirection: 'column',
              alignItems: 'center',
              gap: 8,
              background: dragging
                ? 'rgba(124,58,237,0.05)'
                : selectedFile
                  ? 'rgba(34,197,94,0.04)'
                  : 'transparent',
              cursor: 'pointer',
              transition: 'all 0.15s',
            }}
          >
            {selectedFile ? (
              <>
                <div
                  style={{
                    width: 34,
                    height: 34,
                    borderRadius: '50%',
                    background: 'rgba(34,197,94,0.12)',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                  }}
                >
                  <svg
                    width="16"
                    height="16"
                    viewBox="0 0 16 16"
                    fill="none"
                    stroke="#206944"
                    strokeWidth="2"
                  >
                    <path
                      d="M3 8l3 3 7-7"
                      strokeLinecap="round"
                      strokeLinejoin="round"
                    />
                  </svg>
                </div>

                <p
                  style={{
                    margin: 0,
                    fontSize: 13,
                    color: '#20182e',
                    fontWeight: 600,
                    overflowWrap: 'anywhere',
                    textAlign: 'center',
                  }}
                >
                  {selectedFile.name}
                </p>

                <p
                  style={{
                    margin: 0,
                    fontSize: 12,
                    color: 'var(--text-muted)',
                  }}
                >
                  {(selectedFile.size / 1024 / 1024).toFixed(2)} MB · Click to
                  replace
                </p>
              </>
            ) : (
              <>
                <svg
                  width="32"
                  height="32"
                  viewBox="0 0 32 32"
                  fill="none"
                  stroke="#5f556e"
                  strokeWidth="1.5"
                >
                  <path
                    d="M16 4v16M8 12l8-8 8 8"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                  />
                  <path
                    d="M4 24v2a2 2 0 0 0 2 2h20a2 2 0 0 0 2-2v-2"
                    strokeLinecap="round"
                  />
                </svg>

                <p
                  style={{
                    margin: 0,
                    fontSize: 13,
                    color: '#554c65',
                    fontWeight: 500,
                  }}
                >
                  Drag and drop ZIP file here
                </p>

                <p
                  style={{
                    margin: 0,
                    fontSize: 12,
                    color: 'var(--text-muted)',
                  }}
                >
                  or click to browse
                </p>

                <p
                  style={{
                    margin: '8px 0 0',
                    fontSize: 12,
                    color: '#475569',
                  }}
                >
                  Maximum file size: 50 MB
                </p>
              </>
            )}
          </div>
        </Card>

        {error && (
          <div
            style={{
              padding: '11px 14px',
              marginBottom: 16,
              borderRadius: 8,
              border: '1px solid rgba(239,68,68,0.25)',
              background: 'rgba(239,68,68,0.07)',
              color: '#a52236',
              fontSize: 12,
            }}
          >
            {error}
          </div>
        )}

        <Card
          style={{
            padding: 20,
            marginBottom: 32,
            background: 'rgba(124,58,237,0.05)',
            border: '1px solid rgba(124,58,237,0.15)',
          }}
        >
          <div
            style={{
              display: 'flex',
              gap: 12,
              alignItems: 'flex-start',
            }}
          >
            <svg
              width="16"
              height="16"
              viewBox="0 0 16 16"
              fill="none"
              stroke="#6534b6"
              strokeWidth="1.5"
              style={{
                flexShrink: 0,
                marginTop: 1,
              }}
            >
              <path d="M8 1L13 3.5V7C13 10.5 10.5 13.5 8 14.5C5.5 13.5 3 10.5 3 7V3.5L8 1Z" />
            </svg>

            <div>
              <div
                style={{
                  fontSize: 12,
                  fontWeight: 600,
                  color: '#6534b6',
                  marginBottom: 4,
                }}
              >
                Privacy Notice
              </div>

              <div
                style={{
                  fontSize: 12,
                  color: 'var(--text-muted)',
                  lineHeight: 1.6,
                }}
              >
                Repository contents are processed temporarily and automatically
                deleted after assessment. Reports retain findings and remediation guidance.
              </div>
            </div>
          </div>
        </Card>

        <div
          style={{
            display: 'flex',
            justifyContent: 'flex-end',
          }}
        >
          <Button onClick={handleNext}>
            Next
            <svg
              width="14"
              height="14"
              viewBox="0 0 14 14"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
            >
              <path d="M3 7h8M7 3l4 4-4 4" />
            </svg>
          </Button>
        </div>
      </div>
    </div>
  )
}


// ─── Screen 3: Assessment Review ─────────────────────────────────────────────

const ASSESSMENT_CHECKS = [
  {
    label: 'Source Code Analysis',
    desc: 'Rule-based static analysis examines source code for potentially insecure patterns.',
  },
  {
    label: 'Dependency Assessment',
    desc: 'Dependency manifests are checked for packages associated with known vulnerabilities.',
  },
  {
    label: 'Secret Detection',
    desc: 'Pattern-based checks identify likely hardcoded credentials and exposed secrets.',
  },
  {
    label: 'Configuration Assessment',
    desc: 'Security-relevant configuration files are checked using predefined rules.',
  },
]

function formatFileSize(bytes: number) {
  if (bytes < 1024) return `${bytes} bytes`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / 1024 / 1024).toFixed(2)} MB`
}

function getGitHubRepositoryName(repositoryUrl: string) {
  try {
    const parsed = new URL(repositoryUrl)
    const parts = parsed.pathname
      .replace(/\/+$/, '')
      .replace(/\.git$/i, '')
      .split('/')
      .filter(Boolean)

    if (parts.length === 2) {
      return `${parts[0]}/${parts[1]}`
    }
  } catch {
    // RepositoryScreen already validates GitHub URLs.
  }

  return repositoryUrl
}

function ScanConfigScreen({
  navigate,
  assessmentInput,
  onStartAssessment,
}: {
  navigate: (s: Screen) => void
  assessmentInput: AssessmentInput | null
  onStartAssessment: () => void
}) {
  const [sourceCheck, setSourceCheck] = useState<'checking' | 'available' | 'unavailable' | 'unknown'>('checking')

  useEffect(() => {
    const controller = new AbortController()
    getScannerHealth(controller.signal).then(
      result => {
        if (!controller.signal.aborted) {
          setSourceCheck(result.semgrep_available == null ? 'unknown' : result.semgrep_available ? 'available' : 'unavailable')
        }
      },
      () => { if (!controller.signal.aborted) setSourceCheck('unknown') },
    )
    return () => controller.abort()
  }, [])

  if (!assessmentInput) {
    return (
      <div style={{ flex: 1, padding: 'var(--page-padding, 40px 48px)', overflowY: 'auto' }}>
        <div style={{ maxWidth: 760 }}>
          <h1
            style={{
              fontSize: 22,
              fontWeight: 700,
              color: '#20182e',
              margin: '0 0 6px',
            }}
          >
            Assessment Review
          </h1>

          <p
            style={{
              fontSize: 13,
              color: 'var(--text-muted)',
              margin: '0 0 28px',
            }}
          >
            No repository has been selected for assessment.
          </p>

          <Button onClick={() => navigate('repo')}>
            Select Repository
          </Button>
        </div>
      </div>
    )
  }

  const isGitHub = assessmentInput.type === 'GITHUB'

  const repositoryName = isGitHub
    ? getGitHubRepositoryName(assessmentInput.repositoryUrl)
    : assessmentInput.file.name

  const repositoryDetails = isGitHub
    ? [
        ['Input Type', 'GitHub Repository'],
        ['Repository', repositoryName],
        ['Repository URL', assessmentInput.repositoryUrl],
      ]
    : [
        ['Input Type', 'ZIP Archive'],
        ['File Name', assessmentInput.file.name],
        ['Archive Size', formatFileSize(assessmentInput.file.size)],
      ]

  return (
    <div
      style={{
        flex: 1,
        padding: 'var(--page-padding, 40px 48px)',
        overflowY: 'auto',
      }}
    >
      <div style={{ maxWidth: 900 }}>
        <button
          onClick={() => navigate('repo')}
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: 6,
            background: 'none',
            border: 'none',
            cursor: 'pointer',
            color: 'var(--text-muted)',
            fontSize: 13,
            marginBottom: 24,
            padding: 0,
          }}
        >
          <svg
            width="14"
            height="14"
            viewBox="0 0 14 14"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.5"
            strokeLinecap="round"
          >
            <path d="M9 2L4 7l5 5" />
          </svg>
          Change Repository
        </button>

        <h1
          style={{
            fontSize: 22,
            fontWeight: 700,
            color: '#20182e',
            margin: '0 0 6px',
          }}
        >
          Assessment Review
        </h1>

        <p
          style={{
            fontSize: 13,
            color: 'var(--text-muted)',
            margin: '0 0 32px',
          }}
        >
          Review the selected repository and the security assessment mechanisms
          that TALGED will run.
        </p>

        <Card
          style={{
            padding: 22,
            marginBottom: 20,
          }}
        >
          <div
            style={{
              fontSize: 12,
              fontWeight: 700,
              color: '#554c65',
              letterSpacing: '0.06em',
              textTransform: 'uppercase',
              marginBottom: 18,
            }}
          >
            Repository Submission
          </div>

          {repositoryDetails.map(([label, value], index) => (
            <div
              key={label}
              style={{
                display: 'grid',
                gridTemplateColumns: 'var(--grid-summary, 180px minmax(0, 1fr))',
                gap: 18,
                alignItems: 'start',
                paddingBottom:
                  index < repositoryDetails.length - 1 ? 14 : 0,
                marginBottom:
                  index < repositoryDetails.length - 1 ? 14 : 0,
                borderBottom:
                  index < repositoryDetails.length - 1
                    ? '1px solid var(--border)'
                    : 'none',
              }}
            >
              <span
                style={{
                  fontSize: 12,
                  color: 'var(--text-muted)',
                }}
              >
                {label}
              </span>

              <span
                style={{
                  fontSize: 12,
                  color: '#20182e',
                  fontWeight: 500,
                  fontFamily:
                    label === 'Repository URL'
                      ? "'JetBrains Mono', monospace"
                      : 'inherit',
                  overflowWrap: 'anywhere',
                }}
              >
                {value}
              </span>
            </div>
          ))}
        </Card>

        <Card
          style={{
            padding: 22,
            marginBottom: 20,
          }}
        >
          <div
            style={{
              fontSize: 12,
              fontWeight: 700,
              color: '#554c65',
              letterSpacing: '0.06em',
              textTransform: 'uppercase',
              marginBottom: 6,
            }}
          >
            Assessment Mechanisms
          </div>

          <p
            style={{
              fontSize: 12,
              color: 'var(--text-muted)',
              margin: '0 0 20px',
              lineHeight: 1.6,
            }}
          >
            TALGED runs these checks automatically when you start the assessment.
          </p>

          <div
            style={{
              display: 'grid',
              gridTemplateColumns:
                'repeat(auto-fit, minmax(280px, 1fr))',
              gap: 12,
            }}
          >
            {ASSESSMENT_CHECKS.map((check, index) => (
              <div
                key={check.label}
                style={{
                  display: 'flex',
                  alignItems: 'flex-start',
                  gap: 12,
                  padding: '14px 16px',
                  background: 'var(--bg-surface-2)',
                  borderRadius: 10,
                  border: '1px solid var(--border)',
                }}
              >
                <CheckIcon checked={index !== 0 || sourceCheck === 'available'} />

                <div>
                  <div
                    style={{
                      fontSize: 12,
                      fontWeight: 600,
                      color: '#20182e',
                      marginBottom: 3,
                    }}
                  >
                    {check.label}
                  </div>

                  <div
                    style={{
                      fontSize: 12,
                      color: 'var(--text-muted)',
                      lineHeight: 1.5,
                    }}
                  >
                    {check.desc}
                    {index === 0 && sourceCheck !== 'available' && (
                      <p role="status" style={{ margin: '6px 0 0', color: sourceCheck === 'unavailable' ? '#a52236' : undefined }}>
                        {sourceCheck === 'unavailable'
                          ? 'Source-code scanner unavailable. You can still run the other checks. Contact your administrator to restore Semgrep.'
                          : sourceCheck === 'checking' ? 'Checking scanner availability…' : 'Could not verify scanner availability.'}
                      </p>
                    )}
                  </div>
                </div>
              </div>
            ))}
          </div>
        </Card>

        <Card
          style={{
            padding: 20,
            marginBottom: 28,
            background: 'rgba(124,58,237,0.05)',
            border: '1px solid rgba(124,58,237,0.15)',
          }}
        >
          <div
            style={{
              display: 'flex',
              gap: 12,
              alignItems: 'flex-start',
            }}
          >
            <svg
              width="16"
              height="16"
              viewBox="0 0 16 16"
              fill="none"
              stroke="#6534b6"
              strokeWidth="1.5"
              style={{
                flexShrink: 0,
                marginTop: 1,
              }}
            >
              <path d="M8 1L13 3.5V7C13 10.5 10.5 13.5 8 14.5C5.5 13.5 3 10.5 3 7V3.5L8 1Z" />
            </svg>

            <div>
              <div
                style={{
                  fontSize: 12,
                  fontWeight: 600,
                  color: '#6534b6',
                  marginBottom: 4,
                }}
              >
                Privacy Processing
              </div>

              <div
                style={{
                  fontSize: 12,
                  color: 'var(--text-muted)',
                  lineHeight: 1.6,
                }}
              >
                Repository contents are processed in a temporary workspace and
                automatically deleted after assessment. Reports may retain short flagged snippets.
              </div>
            </div>
          </div>
        </Card>

        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            gap: 12,
          }}
        >
          <Button
            variant="secondary"
            onClick={() => navigate('repo')}
          >
            Back
          </Button>

          <Button onClick={onStartAssessment}>
            Start Assessment
            <svg
              width="14"
              height="14"
              viewBox="0 0 14 14"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
            >
              <path d="M3 7h8M7 3l4 4-4 4" />
            </svg>
          </Button>
        </div>
      </div>
    </div>
  )
}

// ─── Screen 4: Assessment in Progress ────────────────────────────────────────

const assessmentStages = [
  ['preparing', 'Preparing repository', 'Getting the repository files ready for assessment.'],
  ['profiling', 'Identifying files', 'Identifying languages, dependency lists, and configuration files.'],
  ['source', 'Checking source code', 'Semgrep is reviewing supported files for potentially unsafe code patterns.'],
  ['dependencies', 'Checking dependencies', 'Looking for known vulnerabilities in packages listed in supported lockfiles.'],
  ['secrets', 'Checking for exposed credentials', 'Looking for patterns that resemble credentials or private keys.'],
  ['configuration', 'Checking configuration', 'Reviewing supported configuration files for potentially unsafe settings.'],
  ['report', 'Preparing results', 'Combining findings and saving the assessment.'],
] as const

const mechanismByStage: Record<string, string> = {
  source: 'sast', dependencies: 'dependency', secrets: 'secret', configuration: 'configuration',
}
const outcomeLabels: Record<string, string> = {
  completed: 'Completed', partial: 'Partial', skipped: 'Skipped', failed: 'Failed', timed_out: 'Timed out',
}

function ScanningScreen({
  assessmentInput,
  startedAt,
  completion,
  onViewResults,
  onStartAnother,
  finishedAt,
  jobStatus,
  jobStage,
  canRetry,
  retryNeedsToken,
  error,
  onRetry,
  navigate,
}: {
  assessmentInput: AssessmentInput | null
  startedAt: number
  completion: { id: string; finishedAt: number } | null
  onViewResults: () => void
  onStartAnother: () => void
  finishedAt: number | null
  jobStatus: AssessmentJob['status'] | 'submitting'
  jobStage: AssessmentJob['stage']
  canRetry: boolean
  retryNeedsToken: boolean
  error: string
  onRetry: () => void
  navigate: (s: Screen) => void
}) {
  const [elapsed, setElapsed] = useState(() => Math.floor((Date.now() - startedAt) / 1000))
  const [outcomes, setOutcomes] = useState<AssessmentDetail['mechanism_statuses'] | null>()
  const completedId = completion?.id

  useEffect(() => {
    if (!completedId) return
    let active = true
    getAssessment(completedId).then(
      report => { if (active) setOutcomes(report.mechanism_statuses ?? null) },
      () => { if (active) setOutcomes(null) },
    )
    return () => { active = false }
  }, [completedId])

  useEffect(() => {
    if (error || completion) return

    const timer = window.setInterval(() => {
      setElapsed(Math.floor((Date.now() - startedAt) / 1000))
    }, 1000)

    return () => window.clearInterval(timer)
  }, [error, completion, startedAt])

  const fmt = (seconds: number) => {
    const minutes = Math.floor(seconds / 60)
    const remainingSeconds = seconds % 60

    return `${String(minutes).padStart(2, '0')}:${String(
      remainingSeconds,
    ).padStart(2, '0')}`
  }

  const inputLabel =
    assessmentInput?.type === 'GITHUB'
      ? getGitHubRepositoryName(assessmentInput.repositoryUrl)
      : assessmentInput?.type === 'ZIP'
        ? assessmentInput.file.name
        : 'Resuming assessment'

  const reconnecting = Boolean(error && getPendingJob())
  const stageIndex = jobStatus === 'running' ? assessmentStages.findIndex(([id]) => id === jobStage) : -1
  const currentStage = assessmentStages[stageIndex]

  if (error) {
    return (
      <div
        style={{
          flex: 1,
          padding: 'var(--page-padding, 40px 48px)',
          overflowY: 'auto',
        }}
      >
        <div style={{ maxWidth: 760 }}>
          <h1
            style={{
              fontSize: 22,
              fontWeight: 700,
              color: '#20182e',
              margin: '0 0 6px',
            }}
          >
            {reconnecting ? 'Connection interrupted' : 'Assessment Failed'}
          </h1>

          <p
            style={{
              fontSize: 13,
              color: 'var(--text-muted)',
              margin: '0 0 28px',
            }}
          >
            {reconnecting
              ? 'TALGED could not retrieve the scan status. This does not mean the scan failed. Reconnect to check the existing assessment without submitting it again.'
              : 'TALGED could not complete the repository assessment.'}
          </p>

          <Card
            style={{
              padding: 22,
              marginBottom: 24,
              border: '1px solid rgba(239,68,68,0.25)',
              background: 'rgba(239,68,68,0.05)',
            }}
          >
            <div
              style={{
                fontSize: 12,
                fontWeight: 700,
                color: '#a52236',
                marginBottom: 8,
              }}
            >
              Error
            </div>

            <div
              style={{
                color: '#554c65',
                fontSize: 12,
                lineHeight: 1.65,
                overflowWrap: 'anywhere',
              }}
            >
              {error}
            </div>
          </Card>

          <div
            style={{
              display: 'flex',
              gap: 12,
            }}
          >
            <Button
              variant="secondary"
              onClick={() => navigate(reconnecting ? 'history' : 'repo')}
            >
              {reconnecting ? 'Back to Scan History' : 'Change Repository'}
            </Button>

            <Button onClick={onRetry} disabled={!canRetry}>
              {reconnecting ? 'Reconnect to assessment' : retryNeedsToken ? 'Enter token to retry' : 'Retry Assessment'}
            </Button>
          </div>
        </div>
      </div>
    )
  }

  return (
    <div
      style={{
        flex: 1,
        padding: 'var(--page-padding, 40px 48px)',
        overflowY: 'auto',
      }}
    >
      <div style={{ maxWidth: 900 }}>
        <h1
          style={{
            fontSize: 22,
            fontWeight: 700,
            color: '#20182e',
            margin: '0 0 6px',
          }}
        >
          {completion ? 'Assessment complete' : 'Assessment in Progress'}
        </h1>

        <p
          style={{
            fontSize: 13,
            color: 'var(--text-muted)',
            margin: '0 0 32px',
          }}
        >
          {completion ? 'Your report is ready to review.' : 'TALGED is processing and assessing the selected repository.'}
        </p>

        <div className="assessment-progress-layout">
          <Card style={{ padding: 28 }}>
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: 16,
                marginBottom: 24,
              }}
            >
              {!completion && <div
                style={{
                  width: 44,
                  height: 44,
                  borderRadius: '50%',
                  background: 'rgba(124,58,237,0.12)',
                  border: '1px solid rgba(124,58,237,0.25)',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  flexShrink: 0,
                }}
              >
                <div
                  style={{
                    width: 18,
                    height: 18,
                    borderRadius: '50%',
                    border: '2px solid #7c3aed',
                    borderTopColor: 'transparent',
                    animation: 'spin 0.8s linear infinite',
                  }}
                />
              </div>}

              <div style={{ minWidth: 0 }}>
                <div
                  style={{
                    color: '#20182e',
                    fontSize: 14,
                    fontWeight: 700,
                    marginBottom: 4,
                  }}
                >
                  {completion ? 'Repository assessment finished' : 'Running repository assessment'}
                </div>

                <div
                  style={{
                    color: 'var(--text-muted)',
                    fontSize: 12,
                    overflowWrap: 'anywhere',
                  }}
                >
                  {inputLabel}
                </div>
              </div>
            </div>

            <div className="assessment-progress">
              <div role="status" className="assessment-progress-status">
                <strong>
                  {completion ? 'Report ready' : currentStage?.[1] ?? (jobStatus === 'submitting' ? 'Submitting repository'
                    : jobStatus === 'queued' ? 'Waiting for a scanner' : 'Assessment running')}
                </strong>
                <p>{completion ? 'Open the results to see the outcome and coverage of each check.' : currentStage?.[2] ?? (
                  jobStatus === 'submitting' ? 'Sending your repository details to TALGED.'
                    : jobStatus === 'queued' ? 'The assessment will start when a scanner is available.'
                      : 'The scan is running. Detailed step information is unavailable right now.'
                )}</p>
                {!completion && currentStage && <p>Step {stageIndex + 1} of {assessmentStages.length}</p>}
              </div>
              <progress
                aria-label="Assessment steps finished"
                data-complete={completion ? 'true' : undefined}
                max={assessmentStages.length}
                value={completion ? assessmentStages.length : currentStage ? stageIndex : undefined}
              />
              {(completion || currentStage) && <ol className="assessment-progress-steps">
                {assessmentStages.map(([id, label], index) => {
                  const mechanism = mechanismByStage[id]
                  const outcome = mechanism ? outcomes?.[mechanism]?.status : 'completed'
                  const statusLabel = completion
                    ? (outcome && outcomeLabels[outcome]) || (outcomes === undefined ? 'Loading outcome…' : 'Outcome unavailable')
                    : index < stageIndex ? 'Step ended' : index === stageIndex ? 'In progress' : 'Pending'
                  return (
                    <li key={id} aria-current={index === stageIndex ? 'step' : undefined}
                      data-finished={completion && outcome === 'completed' ? 'true' : undefined}>
                      <span>{label}</span>
                      <span>{statusLabel}</span>
                    </li>
                  )
                })}
              </ol>}
              {completion && <Button onClick={onViewResults}>View results</Button>}
              {completion && <Button variant="secondary" onClick={onStartAnother}>Start another assessment</Button>}
            </div>
          </Card>

          <div
            style={{
              display: 'flex',
              flexDirection: 'column',
              gap: 20,
            }}
          >
            <Card
              style={{
                padding: 28,
                textAlign: 'center',
              }}
            >
              <div
                style={{
                  fontSize: 12,
                  color: 'var(--text-muted)',
                  textTransform: 'uppercase',
                  letterSpacing: '0.06em',
                  fontWeight: 700,
                  marginBottom: 10,
                }}
              >
                Elapsed Time
              </div>

              <div
                style={{
                  fontFamily: "'JetBrains Mono', monospace",
                  color: '#20182e',
                  fontSize: 32,
                  fontWeight: 700,
                }}
              >
                {fmt(Math.max(0, completion ? Math.floor(((finishedAt ?? completion.finishedAt) - startedAt) / 1000) : elapsed))}
              </div>

              <div
                style={{
                  color: '#475569',
                  fontSize: 12,
                  marginTop: 8,
                  lineHeight: 1.5,
                }}
              >
                {!completion && 'After submission, you can reload this tab to reconnect to your assessment.'}
              </div>
            </Card>

            <Card
              style={{
                padding: 20,
                background: 'rgba(124,58,237,0.05)',
                border: '1px solid rgba(124,58,237,0.15)',
              }}
            >
              <div
                style={{
                  fontSize: 12,
                  color: '#6534b6',
                  fontWeight: 600,
                  marginBottom: 5,
                }}
              >
                Privacy Processing
              </div>

              <div
                style={{
                  fontSize: 12,
                  color: 'var(--text-muted)',
                  lineHeight: 1.6,
                }}
              >
                Repository contents are processed temporarily and automatically
                deleted after assessment. Reports retain findings and remediation guidance.
              </div>
            </Card>
          </div>
        </div>
      </div>
    </div>
  )
}

// ─── Root App ─────────────────────────────────────────────────────────────────

function getErrorMessage(error: unknown) {
  if (error instanceof Error && error.message.trim()) {
    return error.message
  }

  return 'An unexpected error occurred while processing the assessment.'
}

export default function App({ profile }: { profile: ReactNode }) {
  const [resumeJobId] = useState(getPendingJob)
  const [screen, setScreen] = useState<Screen>(resumeJobId ? 'scanning' : 'home')
  const [historyCategory, setHistoryCategory] = useState<AssessmentCheckCategory | ''>('')

  const [assessmentInput, setAssessmentInput] =
    useState<AssessmentInput | null>(null)
  const [privateRetryUrl, setPrivateRetryUrl] = useState<string | null>(null)

  const [assessmentId, setAssessmentId] =
    useState<string | null>(null)

  const [selectedFinding, setSelectedFinding] =
    useState<AssessmentFinding | null>(null)

  const [assessmentError, setAssessmentError] =
    useState('')

  const [assessmentRunning, setAssessmentRunning] =
    useState(Boolean(resumeJobId))
  const [scanStartedAt, setScanStartedAt] = useState(Date.now)
  const [scanFinishedAt, setScanFinishedAt] = useState<number | null>(null)
  const [scanCompletion, setScanCompletion] = useState<{ id: string; finishedAt: number } | null>(null)

  const [jobStatus, setJobStatus] = useState<AssessmentJob['status'] | 'submitting'>(resumeJobId ? 'queued' : 'submitting')
  const [jobStage, setJobStage] = useState<AssessmentJob['stage']>(null)

  function updateJobProgress(status: AssessmentJob['status'], stage: AssessmentJob['stage'], job: AssessmentJob) {
    setJobStatus(status)
    setJobStage(stage)
    const startedAt = job.started_at ?? job.created_at
    if (typeof startedAt === 'number') setScanStartedAt(startedAt * 1000)
    if (typeof job.finished_at === 'number') setScanFinishedAt(job.finished_at * 1000)
  }

  useEffect(() => {
    const jobId = resumeJobId
    if (!jobId) return
    const controller = new AbortController()
    waitForAssessment(jobId, updateJobProgress, controller.signal)
      .then((result) => {
        if (controller.signal.aborted) return
        setScanCompletion({ id: result.assessment_id, finishedAt: Date.now() })
      })
      .catch((error: unknown) => {
        if (!controller.signal.aborted) setAssessmentError(getErrorMessage(error))
      })
      .finally(() => {
        if (!controller.signal.aborted) setAssessmentRunning(false)
      })
    return () => controller.abort()
  }, [resumeJobId])

  const navigate = (nextScreen: Screen) => {
    const returnToScan = nextScreen === 'repo' && (assessmentRunning || getPendingJob() || scanCompletion)
    if (nextScreen === 'repo' && !returnToScan) setPrivateRetryUrl(null)
    setScreen(returnToScan ? 'scanning' : nextScreen)
  }

  const openAssessment = (id: string) => {
    if (scanCompletion?.id === id) setScanCompletion(null)
    setAssessmentId(id)
    setSelectedFinding(null)
    setScreen('results')
  }

  const openFinding = (
    finding: AssessmentFinding,
  ) => {
    setSelectedFinding(finding)
    setScreen('detail')
  }

  const startAssessment = async () => {
    let jobId = getPendingJob()
    if ((!assessmentInput && !jobId) || assessmentRunning) {
      return
    }
    if (!jobId && assessmentInput?.type === 'GITHUB' && assessmentInput.requiresToken) {
      setPrivateRetryUrl(assessmentInput.repositoryUrl)
      setScreen('repo')
      return
    }

    setAssessmentError('')
    setScanFinishedAt(null)
    if (!jobId) setScanStartedAt(Date.now())
    setAssessmentRunning(true)
    setSelectedFinding(null)
    setAssessmentId(null)
    setScreen('scanning')
    setJobStatus(jobId ? 'queued' : 'submitting')
    setJobStage(null)

    try {
      if (!jobId && assessmentInput) {
        const job = assessmentInput.type === 'ZIP'
          ? await uploadRepository(assessmentInput.file)
          : await assessGitHubRepository(assessmentInput.repositoryUrl, assessmentInput.token)
        if (assessmentInput.type === 'GITHUB' && assessmentInput.token) {
          setAssessmentInput({
            type: 'GITHUB', repositoryUrl: assessmentInput.repositoryUrl, requiresToken: true,
          })
        }
        jobId = job.job_id
      }
      if (!jobId) throw new Error('No assessment job was created.')
      const response = await waitForAssessment(jobId, updateJobProgress)

      if (!response?.assessment_id) {
        throw new Error(
          'The backend completed the request but did not return an assessment ID.',
        )
      }

      setScanCompletion({ id: response.assessment_id, finishedAt: Date.now() })
      setAssessmentError('')
    } catch (error) {
      setAssessmentError(getErrorMessage(error))
    } finally {
      setAssessmentRunning(false)
    }
  }

  return (
    <div
      className="app-shell"
      style={{
        display: 'flex',
        minHeight: '100vh',
        background: 'var(--bg-base)',
      }}
    >
      <Sidebar
        current={screen}
        navigate={navigate}
      />

      <main
        id="main-content"
        tabIndex={-1}
        style={{
          flex: 1,
          minWidth: 0,
          display: 'flex',
          flexDirection: 'column',
          minHeight: '100vh',
          overflowX: 'hidden',
        }}
      >
        <div className="workspace-account">{profile}</div>
        <div
          key={screen + (screen === 'results' ? String(assessmentId) : '')}
          className="animate-fade-in"
          style={{
            flex: 1,
            display: 'flex',
            flexDirection: 'column',
          }}
        >
          {screen === 'home' && (
            <HomeScreen navigate={navigate} openAssessment={openAssessment} />
          )}

          {screen === 'about' && (
            <AboutScreen navigate={navigate} />
          )}

          {screen === 'privacy' && (
            <PrivacyScreen navigate={navigate} />
          )}

          {screen === 'repo' && (
            <RepositoryScreen
              navigate={navigate}
              privateRetryUrl={privateRetryUrl}
              onSelectInput={(input) => {
                setAssessmentInput(input)
                setPrivateRetryUrl(null)
                setAssessmentError('')
              }}
            />
          )}

          {screen === 'config' && (
            <ScanConfigScreen
              navigate={navigate}
              assessmentInput={assessmentInput}
              onStartAssessment={startAssessment}
            />
          )}

          {screen === 'scanning' && (
            <ScanningScreen
              startedAt={scanStartedAt}
              finishedAt={scanFinishedAt}
              completion={scanCompletion}
              onViewResults={() => { if (scanCompletion) openAssessment(scanCompletion.id) }}
              onStartAnother={() => {
                setScanCompletion(null)
                setAssessmentInput(null)
                setScreen('repo')
              }}
              jobStatus={jobStatus}
              jobStage={jobStage}
              canRetry={Boolean(assessmentInput || getPendingJob())}
              retryNeedsToken={assessmentInput?.type === 'GITHUB' && Boolean(assessmentInput.requiresToken)}
              navigate={navigate}
              assessmentInput={assessmentInput}
              error={assessmentError}
              onRetry={startAssessment}
            />
          )}

          {screen === 'history' && (
            <HistoryScreen
              category={historyCategory}
              onCategoryChange={setHistoryCategory}
              navigate={navigate}
              onOpenAssessment={openAssessment}
            />
          )}

          {screen === 'results' &&
            assessmentId !== null && (
              <AssessmentResultsScreen
                assessmentId={assessmentId}
                navigate={navigate}
                onOpenFinding={openFinding}
              />
            )}

          {screen === 'results' &&
            assessmentId === null && (
              <div
                style={{
                  padding: 'var(--page-padding, 40px 48px)',
                  color: '#554c65',
                }}
              >
                No assessment selected.
              </div>
            )}

          {screen === 'detail' &&
            selectedFinding !== null && (
              <RealFindingDetailScreen
                finding={selectedFinding}
                onBack={() => navigate('results')}
              />
            )}
        </div>
      </main>
    </div>
  )
}
