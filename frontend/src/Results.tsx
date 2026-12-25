import { useState } from 'react'
import type { Issue, Report, Severity } from './api'
import { formatTime } from './format'
import { Timeline } from './Timeline'

const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low']

function SeverityMark({ level }: { level: Severity }) {
  // Filled bars show the level without relying on colour.
  const filled = 4 - SEVERITIES.indexOf(level)
  return (
    <span className={`severity severity-${level}`}>
      <svg viewBox="0 0 18 12" aria-hidden="true">
        {[0, 1, 2, 3].map((i) => (
          <rect key={i} x={i * 5} y={9 - i * 3} width="3" height={3 + i * 3} className={i < filled ? 'on' : 'off'} />
        ))}
      </svg>
      {level}
    </span>
  )
}

function IssueRow({ issue }: { issue: Issue }) {
  return (
    <details className="issue">
      <summary>
        <SeverityMark level={issue.severity} />
        <span className="issue-title">{issue.title}</span>
        <span className="issue-category">{issue.category}</span>
        <span className="issue-count">{issue.count.toLocaleString('en')}×</span>
      </summary>
      <div className="issue-body">
        <div>
          <h4>What to do</h4>
          <ul>{issue.steps.map((step) => <li key={step}>{step}</li>)}</ul>
          {issue.first_seen && (
            <p className="muted">
              First seen {formatTime(issue.first_seen)}, last seen {formatTime(issue.last_seen)} UTC
            </p>
          )}
        </div>
        <div>
          <h4>{issue.count > issue.samples.length ? `First ${issue.samples.length} matching entries` : 'Matching entries'}</h4>
          <ol className="printout">
            {issue.samples.map((s) => (
              <li key={s.line}><span className="line-number">{s.line}</span><code>{s.text}</code></li>
            ))}
          </ol>
        </div>
      </div>
    </details>
  )
}

export function Results({ report, name }: { report: Report; name: string }) {
  const [severity, setSeverity] = useState<Severity | 'all'>('all')
  const [query, setQuery] = useState('')
  const text = query.trim().toLowerCase()
  const issues = report.issues.filter(
    (i) =>
      (severity === 'all' || i.severity === severity) &&
      (!text || `${i.title} ${i.category} ${i.samples.map((s) => s.text).join(' ')}`.toLowerCase().includes(text)),
  )
  const errors = (report.levels.ERROR ?? 0) + (report.levels.CRITICAL ?? 0)

  function download() {
    const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' }))
    const link = document.createElement('a')
    link.href = url
    link.download = 'log-report.json'
    link.click()
    URL.revokeObjectURL(url)
  }

  return (
    <div className="results">
      <div className="verdict">
        <div>
          <h2>
            {report.issue_count === 0
              ? 'No problems found'
              : `${report.issue_count} ${report.issue_count === 1 ? 'problem' : 'problems'} found`}
          </h2>
          <p>
            {name}: {report.lines.toLocaleString('en')} lines, {errors.toLocaleString('en')} errors and{' '}
            {(report.levels.WARNING ?? 0).toLocaleString('en')} warnings.
            {report.truncated && ' The file was longer than the line limit, so only the first part was checked.'}
          </p>
        </div>
        <button className="secondary" onClick={download}>Download report</button>
      </div>

      {report.ai && (
        <section className={`ai ai-${report.ai.status}`}>
          <h2>AI summary</h2>
          <p>{report.ai.text}</p>
          {report.ai.status === 'ok' && report.issue_count > 0 && (
            <p className="muted">Written by a language model. Check it against the entries below.</p>
          )}
        </section>
      )}

      {report.anomalies.length > 0 && (
        <section>
          <h2>Unusual activity</h2>
          <ul className="anomalies">
            {report.anomalies.map((a, i) => (
              <li key={i}>
                <SeverityMark level={a.severity} />
                <span><strong>{a.title}</strong> {a.detail}</span>
                <time>{formatTime(a.at)}</time>
              </li>
            ))}
          </ul>
        </section>
      )}

      {report.timeline.length > 1 && <Timeline buckets={report.timeline} seconds={report.bucket_seconds} />}

      {report.issues.length > 0 && (
        <section>
          <div className="section-head">
            <h2>Problems</h2>
            <div className="filters">
              <input type="search" aria-label="Search problems" placeholder="Search problems" value={query} onChange={(e) => setQuery(e.target.value)} />
              <select aria-label="Severity" value={severity} onChange={(e) => setSeverity(e.target.value as Severity | 'all')}>
                <option value="all">All severities</option>
                {SEVERITIES.map((s) => <option key={s} value={s}>{s[0]!.toUpperCase() + s.slice(1)}</option>)}
              </select>
            </div>
          </div>
          {issues.map((issue) => <IssueRow key={issue.id} issue={issue} />)}
          {issues.length === 0 && <p className="muted">No problems match these filters.</p>}
          {report.issue_count > report.issues.length && (
            <p className="muted">Showing the {report.issues.length} most serious of {report.issue_count} problems.</p>
          )}
        </section>
      )}
    </div>
  )
}
