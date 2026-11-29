import {
  useLayoutEffect,
  useRef,
  useState,
} from 'react'

import type {
  AssessmentFinding,
  FindingSeverity,
} from '../types/assessment'
import { findingReview } from '../services/findingExplanation'
import { explainCvssVector } from '../services/cvssExplanation'


interface FindingDetailScreenProps {
  finding: AssessmentFinding
  onBack: () => void
}


function severityColor(
  severity: FindingSeverity,
) {
  switch (severity) {
    case 'CRITICAL':
      return '#b32640'

    case 'HIGH':
      return '#a34613'

    case 'MEDIUM':
      return '#795509'

    case 'LOW':
      return '#206944'

    case 'INFO':
      return '#3b82f6'

    default:
      return '#5f556e'
  }
}


function DetailItem({
  label,
  value,
  mono = false,
}: {
  label: string
  value:
    | string
    | number
    | null
    | undefined
  mono?: boolean
}) {
  if (
    value === null ||
    value === undefined ||
    value === ''
  ) {
    return null
  }

  return (
    <div>
      <div
        style={{
          color: 'var(--text-muted)',
          fontSize: 12,
          fontWeight: 600,
          textTransform: 'uppercase',
          letterSpacing: '0.05em',
          marginBottom: 5,
        }}
      >
        {label}
      </div>

      <div
        style={{
          color: '#453b54',
          fontSize: 12,
          lineHeight: 1.6,
          overflowWrap: 'anywhere',
          fontFamily: mono
            ? 'JetBrains Mono, monospace'
            : 'inherit',
        }}
      >
        {value}
      </div>
    </div>
  )
}


function Section({
  title,
  children,
}: {
  title: string
  children: React.ReactNode
}) {
  return (
    <section
      style={{
        padding: 20,
        borderRadius: 10,
        border:
          '1px solid var(--border)',
        background:
          'var(--bg-surface)',
      }}
    >
      <h2
        style={{
          margin: '0 0 14px',
          color: '#20182e',
          fontSize: 13,
          fontWeight: 700,
        }}
      >
        {title}
      </h2>

      {children}
    </section>
  )
}


export default function FindingDetailScreen({
  finding,
  onBack,
}: FindingDetailScreenProps) {
  const [copyStatus, setCopyStatus] = useState('')
  const suggestedFix = finding.suggested_fix
  const cvssFactors = explainCvssVector(finding.cvss_vector)
  const pageRef =
    useRef<HTMLDivElement | null>(null)

  const color =
    severityColor(finding.severity)


  /*
   * Always open a finding at the top.
   *
   * This resets both possible scroll
   * containers:
   *
   * 1. Browser/document scroll
   * 2. Finding detail page scroll
   */
  useLayoutEffect(() => {
    window.scrollTo({
      top: 0,
      left: 0,
      behavior: 'auto',
    })

    if (pageRef.current) {
      pageRef.current.scrollTo({
        top: 0,
        left: 0,
        behavior: 'auto',
      })
    }
  }, [finding.id])


  const location =
    finding.file && finding.line
      ? `${finding.file}:${finding.line}`
      : finding.file ||
        'Repository level'


  return (
    <div
      ref={pageRef}
      style={{
        flex: 1,
        padding: 'var(--page-padding, 40px 48px)',
        overflowY: 'auto',
      }}
    >
      <button
        type="button"
        onClick={onBack}
        style={{
          background: 'none',
          border: 'none',
          padding: 0,
          marginBottom: 22,
          color: 'var(--text-action)',
          cursor: 'pointer',
          fontSize: 12,
          fontWeight: 500,
        }}
      >
        ← Back to Assessment Results
      </button>


      <div
        style={{
          marginBottom: 24,
        }}
      >
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            flexWrap: 'wrap',
            gap: 10,
            marginBottom: 12,
          }}
        >
          <span
            style={{
              padding: '5px 9px',
              borderRadius: 5,
              color,
              background: `${color}18`,
              fontSize: 12,
              fontWeight: 700,
              letterSpacing: '0.04em',
            }}
          >
            {finding.severity}
          </span>

          <span
            style={{
              color: 'var(--text-action)',
              fontSize: 12,
              fontWeight: 600,
            }}
          >
            {finding.category}
          </span>

          <span
            style={{
              color: 'var(--text-muted)',
              fontSize: 12,
            }}
          >
            {finding.scanner}
          </span>
        </div>


        <h1
          style={{
            margin: '0 0 10px',
            color: '#20182e',
            fontSize: 22,
            lineHeight: 1.35,
            fontWeight: 700,
          }}
        >
          {finding.title}
        </h1>


        <div
          style={{
            color: 'var(--text-muted)',
            fontFamily:
              'JetBrains Mono, monospace',
            fontSize: 12,
            overflowWrap: 'anywhere',
          }}
        >
          {location}
        </div>
      </div>


      <div
        style={{
          display: 'grid',
          gridTemplateColumns:
            'var(--grid-four, repeat(4, minmax(0, 1fr)))',
          gap: 12,
          marginBottom: 20,
        }}
      >
        <div
          style={{
            padding: '15px 17px',
            borderRadius: 9,
            border:
              '1px solid var(--border)',
            background:
              'var(--bg-surface)',
          }}
        >
          <DetailItem
            label="Severity"
            value={finding.severity}
          />
        </div>


        <div
          style={{
            padding: '15px 17px',
            borderRadius: 9,
            border:
              '1px solid var(--border)',
            background:
              'var(--bg-surface)',
          }}
        >
          <DetailItem
            label="CVSS Score"
            value={
              finding.cvss_score !== null
                ? finding.cvss_score
                : 'Not provided'
            }
          />
        </div>


        <div
          style={{
            padding: '15px 17px',
            borderRadius: 9,
            border:
              '1px solid var(--border)',
            background:
              'var(--bg-surface)',
          }}
        >
          <DetailItem
            label="Scanner"
            value={finding.scanner}
          />
        </div>


        <div
          style={{
            padding: '15px 17px',
            borderRadius: 9,
            border:
              '1px solid var(--border)',
            background:
              'var(--bg-surface)',
          }}
        >
          <DetailItem
            label="Category"
            value={finding.category}
          />
        </div>
      </div>


      <div
        style={{
          display: 'grid',
          gridTemplateColumns:
            'var(--grid-detail, 2fr 1fr)',
          gap: 16,
          alignItems: 'start',
        }}
      >
        <div
          style={{
            display: 'flex',
            flexDirection: 'column',
            gap: 16,
          }}
        >
          <Section title="What was found">
            <p style={{ color: 'var(--text-secondary)', fontSize: 14, lineHeight: 1.7, maxWidth: '75ch' }}>
              {finding.description || finding.message || 'No additional description was provided.'}
            </p>
            <p
              style={{
                margin: 0,
                color: 'var(--text-secondary)',
                fontSize: 14,
                lineHeight: 1.75,
                maxWidth: '75ch',
                overflowWrap: 'anywhere',
              }}
            >
              {findingReview(finding)}
            </p>
          </Section>


          <Section title="What to check or fix">
            {suggestedFix && (
              <div className="suggested-fix">
                <h3>Flagged code</h3>
                <pre><code>{suggestedFix.original}</code></pre>
                <h3>Suggested replacement</h3>
                <pre><code>{suggestedFix.replacement}</code></pre>
                <button type="button" onClick={async () => {
                  try {
                    await navigator.clipboard.writeText(suggestedFix.replacement)
                    setCopyStatus('Replacement copied.')
                  } catch {
                    setCopyStatus('Copy unavailable. Select the replacement text to copy it.')
                  }
                }}>Copy replacement</button>
                <span role="status">{copyStatus}</span>
              </div>
            )}
            <p
              style={{
                margin: 0,
                color: '#453b54',
                fontSize: 14,
                lineHeight: 1.75,
                maxWidth: '75ch',
                overflowWrap: 'anywhere',
              }}
            >
              {finding.recommendation ||
                'Review the identified security issue and apply an appropriate secure implementation.'}
            </p>

            {finding.recommended_action && (
              <div
                style={{
                  marginTop: 12,
                  padding: '10px 14px',
                  borderRadius: 8,
                  background:
                    'rgba(34, 197, 94, 0.08)',
                  border:
                    '1px solid rgba(34, 197, 94, 0.2)',
                }}
              >
                <div
                  style={{
                    fontSize: 12,
                    fontWeight: 700,
                    color: '#4ade80',
                    margin: '0 0 4px',
                    textTransform: 'uppercase',
                    letterSpacing: '0.05em',
                  }}
                >
                  Suggested next step
                </div>

                <div
                  style={{
                    margin: 0,
                    color: '#20182e',
                    fontSize: 13,
                    fontWeight: 500,
                    lineHeight: 1.6,
                  }}
                >
                  {finding.recommended_action}
                </div>
              </div>
            )}


            {finding.guidance_source && (
              <div
                style={{
                  marginTop: 14,
                  paddingTop: 12,
                  borderTop:
                    '1px solid var(--border)',
                  color: 'var(--text-muted)',
                  fontSize: 12,
                }}
              >
                Guidance source:{' '}

                <span
                  style={{
                    color: '#554c65',
                  }}
                >
                  {
                    finding.guidance_source
                  }
                </span>
              </div>
            )}
          </Section>


          {finding.message &&
            finding.message !==
              finding.description && (
              <Section title="Original scanner message">
                <p
                  style={{
                    margin: 0,
                    color: '#554c65',
                    fontSize: 12,
                    lineHeight: 1.7,
                  }}
                >
                  {finding.message}
                </p>
              </Section>
            )}
        </div>


        <div
          style={{
            display: 'flex',
            flexDirection: 'column',
            gap: 16,
          }}
        >
          <Section title="Finding Information">
            <div
              style={{
                display: 'flex',
                flexDirection: 'column',
                gap: 16,
              }}
            >
              <DetailItem
                label="Rule ID"
                value={finding.rule_id}
                mono
              />

              <DetailItem
                label="File"
                value={
                  finding.file ||
                  'Repository level'
                }
                mono
              />

              <DetailItem
                label="Line"
                value={finding.line}
              />

              <DetailItem
                label="Package"
                value={finding.package}
                mono
              />

              <DetailItem
                label="Version"
                value={finding.version}
                mono
              />

              <DetailItem
                label="Ecosystem"
                value={finding.ecosystem}
              />
            </div>
          </Section>


          <Section title="Why this CVSS score?">
            {finding.cvss_score == null ? (
              <p>
                No CVSS score is available for this finding. The {finding.severity.toLowerCase()} severity label
                comes from the scan rule or finding data.
              </p>
            ) : (
              <div
                style={{
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 16,
                }}
              >
                <DetailItem
                  label="Score"
                  value={
                    finding.cvss_score
                  }
                />

                <DetailItem
                  label="Version"
                  value={
                    finding.cvss_version
                  }
                />

                <DetailItem
                  label="Vector"
                  value={
                    finding.cvss_vector
                  }
                  mono
                />
                <p style={{ margin: 0 }}>
                  {cvssFactors.length
                    ? 'The recorded score uses the conditions and potential impacts below. These factors describe the vulnerability itself.'
                    : 'This finding has a recorded score, but TALGED has no readable vector to explain its individual factors.'}
                </p>
                {cvssFactors.length > 0 && (
                  <dl className="cvss-factors">
                    {cvssFactors.map(({ key, label, value }) => (
                      <div key={key}><dt>{label}</dt><dd>{value}</dd></div>
                    ))}
                  </dl>
                )}
              </div>
            )}
          </Section>


          <Section title="Correlation & Provenance">
            <div
              style={{
                display: 'flex',
                flexDirection: 'column',
                gap: 16,
              }}
            >
              <DetailItem
                label="Correlated"
                value={
                  finding.correlated
                    ? 'Yes'
                    : 'No'
                }
              />

              <DetailItem
                label={finding.category === 'DEPENDENCY' ? 'Occurrences in scanned lockfile' : 'Evidence Count'}
                value={
                  finding.evidence_count
                }
              />

              <DetailItem
                label="Sources"
                value={
                  finding.sources.length
                    ? finding.sources.join(
                        ', ',
                      )
                    : finding.scanner
                }
              />

              <DetailItem
                label="Source Rule IDs"
                value={
                  finding
                    .source_rule_ids
                    .length
                    ? finding.source_rule_ids.join(
                        ', ',
                      )
                    : finding.rule_id
                }
                mono
              />
            </div>
          </Section>
        </div>
      </div>


      <div
        style={{
          marginTop: 20,
          padding: '12px 14px',
          borderRadius: 8,
          border:
            '1px solid rgba(124,58,237,0.15)',
          background:
            'rgba(124,58,237,0.05)',
          color: 'var(--text-muted)',
          fontSize: 12,
          lineHeight: 1.6,
        }}
      >
        TALGED does not retain repository
        source code after assessment. This
        historical view displays persisted
        assessment metadata and security
        finding information only.
      </div>
    </div>
  )
}
