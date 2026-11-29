import { useEffect, useState } from 'react'
import { getAssessments } from '../services/api'
import type { AssessmentCheckCategory, AssessmentHistoryItem } from '../types/assessment'
import type { Screen } from '../components/Sidebar'

interface HistoryScreenProps {
  navigate: (screen: Screen) => void
  onOpenAssessment: (assessmentId: string) => void
  category: AssessmentCheckCategory | ''
  onCategoryChange: (category: AssessmentCheckCategory | '') => void
}

function formatDate(value: string) {
  const date = new Date(value)

  return new Intl.DateTimeFormat('en-PH', {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
  }).format(date)
}

function formatDuration(milliseconds: number) {
  if (milliseconds < 1000) {
    return `${milliseconds} ms`
  }

  return `${(milliseconds / 1000).toFixed(1)} s`
}

function getHighestSeverity(
  assessment: AssessmentHistoryItem,
): string {
  const summary = assessment.severity_summary

  if (summary.CRITICAL > 0) return 'CRITICAL'
  if (summary.HIGH > 0) return 'HIGH'
  if (summary.MEDIUM > 0) return 'MEDIUM'
  if (summary.LOW > 0) return 'LOW'
  if (summary.INFO > 0) return 'INFO'

  return 'NONE'
}

function getSeverityColor(severity: string) {
  switch (severity) {
    case 'CRITICAL':
      return '#dc2626'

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


function getAssessmentStatusLabel(status: string) {
  switch (status) {
    case 'completed':
      return 'Completed'

    case 'partial':
      return 'Partial'

    case 'failed':
      return 'Failed'

    default:
      return status
        .replaceAll('_', ' ')
        .replace(/\b\w/g, (character) =>
          character.toUpperCase(),
        )
  }
}

function getAssessmentStatusColor(status: string) {
  switch (status) {
    case 'completed':
      return '#206944'

    case 'partial':
      return '#795509'

    case 'failed':
      return '#b32640'

    default:
      return '#554c65'
  }
}

function getAssessmentStatusBackground(status: string) {
  switch (status) {
    case 'completed':
      return 'rgba(34,197,94,0.10)'

    case 'partial':
      return 'rgba(245,158,11,0.10)'

    case 'failed':
      return 'rgba(239,68,68,0.10)'

    default:
      return 'rgba(148,163,184,0.10)'
  }
}

export default function HistoryScreen({
  navigate,
  onOpenAssessment,
  category,
  onCategoryChange,
}: HistoryScreenProps) {
  const [assessments, setAssessments] = useState<
    AssessmentHistoryItem[]
  >([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    let active = true

    async function loadAssessments() {
      try {
        setLoading(true)
        setError(null)

        const data = await getAssessments(category || undefined)

        if (!active) return

        setAssessments(data.assessments)
      } catch (err) {
        if (!active) return

        setError(
          err instanceof Error
            ? err.message
            : 'Unable to load assessment history.',
        )
      } finally {
        if (active) {
          setLoading(false)
        }
      }
    }

    loadAssessments()

    return () => {
      active = false
    }
  }, [category])

  return (
    <div
      style={{
        flex: 1,
        padding: 'var(--page-padding, 40px 48px)',
        overflowY: 'auto',
      }}
    >
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'flex-start',
          gap: 20,
          flexWrap: 'wrap',
          marginBottom: 28,
        }}
      >
        <div>
          <h1
            style={{
              fontSize: 22,
              fontWeight: 700,
              color: '#20182e',
              margin: '0 0 6px',
            }}
          >
            Scan History
          </h1>

          <p
            style={{
              fontSize: 12,
              color: 'var(--text-muted)',
              margin: 0,
            }}
          >
            Review previous repository security assessments and their completion status.
          </p>
        </div>

        <button
          type="button"
          onClick={() => navigate('repo')}
          style={{
            border: 'none',
            borderRadius: 8,
            padding: '9px 14px',
            cursor: 'pointer',
            color: '#ffffff',
            fontSize: 12,
            fontWeight: 600,
            background:
              'var(--accent-purple)',
          }}
        >
          New Assessment
        </button>
      </div>

      <label className="history-category-filter">
        Filter by finding type
        <select value={category} onChange={event => onCategoryChange(event.target.value as AssessmentCheckCategory | '')}>
          <option value="">All assessments</option>
          <option value="SAST">SAST (source code)</option>
          <option value="DEPENDENCY">Dependency</option>
          <option value="SECRET">Secret detection</option>
          <option value="CONFIGURATION">Configuration</option>
        </select>
      </label>

      {loading && (
        <div
          style={{
            padding: 24,
            background: 'var(--bg-surface)',
            border: '1px solid var(--border)',
            borderRadius: 12,
            color: '#554c65',
            fontSize: 13,
          }}
        >
          Loading assessment history...
        </div>
      )}

      {!loading && error && (
        <div
          style={{
            padding: 18,
            borderRadius: 10,
            border: '1px solid rgba(239,68,68,0.25)',
            background: 'rgba(239,68,68,0.06)',
            color: '#a52236',
            fontSize: 13,
          }}
        >
          {error}
        </div>
      )}

      {!loading && !error && assessments.length === 0 && (
        <div
          style={{
            padding: 30,
            borderRadius: 12,
            background: 'var(--bg-surface)',
            border: '1px solid var(--border)',
            textAlign: 'center',
          }}
        >
          <div
            style={{
              color: '#20182e',
              fontWeight: 600,
              marginBottom: 6,
            }}
          >
            {category ? 'No assessments with this finding type' : 'No assessments yet'}
          </div>

          <div
            style={{
              color: 'var(--text-muted)',
              fontSize: 12,
              marginBottom: 16,
            }}
          >
            {category ? 'Choose another finding type or show all assessments.'
              : 'Submit a GitHub repository or ZIP archive to begin an assessment.'}
          </div>

          <button
            type="button"
            onClick={() => category ? onCategoryChange('') : navigate('repo')}
            style={{
              border: 'none',
              borderRadius: 8,
              padding: '9px 14px',
              cursor: 'pointer',
              color: '#ffffff',
              fontSize: 12,
              fontWeight: 600,
              background:
                'var(--accent-purple)',
            }}
          >
            {category ? 'Show all assessments' : 'Start Assessment'}
          </button>
        </div>
      )}

      {!loading && !error && assessments.length > 0 && (
        <div
          style={{
            display: 'flex',
            flexDirection: 'column',
            gap: 12,
          }}
        >
          {assessments.map((assessment) => {
            const severity = getHighestSeverity(assessment)

            return (
              <button
                type="button"
                key={assessment.assessment_id}
                className="finding-row"
                onClick={() =>
                  onOpenAssessment(assessment.assessment_id)
                }
                style={{
                  width: '100%',
                  textAlign: 'left',
                  border:
                    assessment.status === 'partial'
                      ? '1px solid rgba(245,158,11,0.28)'
                      : assessment.status === 'failed'
                        ? '1px solid rgba(239,68,68,0.28)'
                        : '1px solid var(--border)',
                  background: 'var(--bg-surface)',
                  borderRadius: 12,
                  padding: '18px 20px',
                  cursor: 'pointer',
                  fontFamily: 'inherit',
                }}
              >
                <div
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'flex-start',
                    gap: 20,
                  }}
                >
                  <div style={{ minWidth: 0, flex: 1 }}>
                    <div
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: 10,
                        marginBottom: 7,
                      }}
                    >
                      <span
                        style={{
                          color: '#20182e',
                          fontSize: 14,
                          fontWeight: 700,
                          overflow: 'hidden',
                          textOverflow: 'ellipsis',
                          whiteSpace: 'nowrap',
                        }}
                      >
                        {assessment.repository_name}
                      </span>

                      <span
                        style={{
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: 4,
                          flexShrink: 0,
                          padding: '3px 7px',
                          borderRadius: 5,
                          background:
                            assessment.input_type === 'GITHUB'
                              ? 'rgba(59,130,246,0.1)'
                              : 'rgba(124,58,237,0.1)',
                          color:
                            assessment.input_type === 'GITHUB'
                              ? '#245eae'
                              : '#6534b6',
                          fontSize: 12,
                          fontWeight: 700,
                          letterSpacing: '0.04em',
                        }}
                      >
                        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                          {assessment.input_type === 'GITHUB' ? (
                            <path d="M9 19c-4.3 1.3-4.3-2.2-6-2.7m12 5v-3.4a3 3 0 0 0-.8-2.3c2.7-.3 5.6-1.3 5.6-6A4.7 4.7 0 0 0 18.5 6a4.4 4.4 0 0 0-.1-3.4S17.4 2.3 15 4a12 12 0 0 0-6 0C6.6 2.3 5.6 2.6 5.6 2.6A4.4 4.4 0 0 0 5.5 6a4.7 4.7 0 0 0-1.3 3.6c0 4.7 2.9 5.7 5.6 6a3 3 0 0 0-.8 2.3v3.4" />
                          ) : (
                            <path d="M6 3h9l4 4v14H6zM14 3v5h5M10 4h2m-1 3h2m-3 3h2m-1 3h2m-3 3h3v3h-3z" />
                          )}
                        </svg>
                        {assessment.input_type === 'GITHUB' ? 'GitHub' : 'ZIP'}
                      </span>


                      <span
                        style={{
                          padding: '3px 7px',
                          borderRadius: 999,
                          background:
                            getAssessmentStatusBackground(
                              assessment.status,
                            ),
                          color:
                            getAssessmentStatusColor(
                              assessment.status,
                            ),
                          fontSize: 12,
                          fontWeight: 700,
                          letterSpacing: '0.04em',
                          textTransform: 'uppercase',
                        }}
                      >
                        {getAssessmentStatusLabel(
                          assessment.status,
                        )}
                      </span>
                    </div>

                    <div
                      style={{
                        color: 'var(--text-muted)',
                        fontSize: 12,
                      }}
                    >
                      {formatDate(assessment.created_at)}
                    </div>
                  </div>

                  <div
                    style={{
                      minWidth: 90,
                      textAlign: 'right',
                    }}
                  >
                    <div
                      style={{
                        color: getSeverityColor(severity),
                        fontSize: 12,
                        fontWeight: 700,
                        marginBottom: 4,
                      }}
                    >
                      {severity === 'NONE'
                        ? 'No Findings'
                        : severity}
                    </div>

                    <div
                      style={{
                        color: 'var(--text-muted)',
                        fontSize: 12,
                      }}
                    >
                      Highest severity
                    </div>
                  </div>
                </div>

                <div
                  style={{
                    display: 'grid',
                    gridTemplateColumns:
                      'var(--grid-four, repeat(4, minmax(0, 1fr)))',
                    gap: 12,
                    marginTop: 18,
                    paddingTop: 14,
                    borderTop: '1px solid var(--border)',
                  }}
                >
                  <div>
                    <div
                      style={{
                        color: 'var(--text-muted)',
                        fontSize: 12,
                        textTransform: 'uppercase',
                        letterSpacing: '0.05em',
                        marginBottom: 4,
                      }}
                    >
                      Findings
                    </div>

                    <div
                      style={{
                        color: '#20182e',
                        fontSize: 13,
                        fontWeight: 600,
                      }}
                    >
                      {assessment.consolidated_findings_count}
                    </div>
                  </div>

                  <div>
                    <div
                      style={{
                        color: 'var(--text-muted)',
                        fontSize: 12,
                        textTransform: 'uppercase',
                        letterSpacing: '0.05em',
                        marginBottom: 4,
                      }}
                    >
                      Files
                    </div>

                    <div
                      style={{
                        color: '#20182e',
                        fontSize: 13,
                        fontWeight: 600,
                      }}
                    >
                      {assessment.total_files}
                    </div>
                  </div>

                  <div>
                    <div
                      style={{
                        color: 'var(--text-muted)',
                        fontSize: 12,
                        textTransform: 'uppercase',
                        letterSpacing: '0.05em',
                        marginBottom: 4,
                      }}
                    >
                      Processing
                    </div>

                    <div
                      style={{
                        color: '#20182e',
                        fontSize: 13,
                        fontWeight: 600,
                      }}
                    >
                      {formatDuration(
                        assessment.processing_time_ms,
                      )}
                    </div>
                  </div>

                  <div>
                    <div
                      style={{
                        color: 'var(--text-muted)',
                        fontSize: 12,
                        textTransform: 'uppercase',
                        letterSpacing: '0.05em',
                        marginBottom: 4,
                      }}
                    >
                      Status
                    </div>

                    <div
                      style={{
                        color:
                          getAssessmentStatusColor(
                            assessment.status,
                          ),
                        fontSize: 13,
                        fontWeight: 600,
                      }}
                    >
                      {getAssessmentStatusLabel(
                        assessment.status,
                      )}
                    </div>
                  </div>
                </div>
              </button>
            )
          })}
        </div>
      )}
    </div>
  )
}
