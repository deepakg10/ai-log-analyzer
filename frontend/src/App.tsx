import { useEffect, useRef, useState, type DragEvent } from 'react'
import sample from '../../samples/web-shop.log?raw'
import { analyzeLog, getHealth, type Health, type Report } from './api'
import { Results } from './Results'

export default function App() {
  const [health, setHealth] = useState<Health | null>(null)
  const [pasted, setPasted] = useState('')
  const [useAi, setUseAi] = useState(false)
  const [busy, setBusy] = useState(false)
  const [dragging, setDragging] = useState(false)
  const [error, setError] = useState('')
  const [result, setResult] = useState<{ name: string; report: Report } | null>(null)
  const picker = useRef<HTMLInputElement>(null)

  useEffect(() => {
    getHealth().then(setHealth, (e: Error) => setError(e.message))
  }, [])

  async function run(file: File) {
    if (busy) return
    setError('')
    if (health && file.size > health.max_upload_mb * 1024 * 1024) {
      setError(`${file.name} is larger than ${health.max_upload_mb} MB. Upload a smaller part of the log.`)
      return
    }
    setBusy(true)
    try {
      setResult({ name: file.name, report: await analyzeLog(file, useAi) })
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  function drop(event: DragEvent) {
    event.preventDefault()
    setDragging(false)
    const file = event.dataTransfer.files[0]
    if (file) void run(file)
  }

  return (
    <main>
      <header>
        <h1>AI Log Analyzer</h1>
        <p>Give it a log file. It groups the errors, spots unusual moments and suggests what to fix first.</p>
      </header>

      <section
        className={dragging ? 'intake dragging' : 'intake'}
        onDragOver={(e) => { e.preventDefault(); setDragging(true) }}
        onDragLeave={() => setDragging(false)}
        onDrop={drop}
      >
        <textarea
          aria-label="Log text"
          placeholder="Paste log lines here, or drop a file"
          spellCheck={false}
          value={pasted}
          onChange={(e) => setPasted(e.target.value)}
        />
        <div className="actions">
          <button disabled={busy || !pasted.trim()} onClick={() => run(new File([pasted], 'Pasted log'))}>
            {busy ? 'Analyzing…' : 'Analyze text'}
          </button>
          <button className="secondary" disabled={busy} onClick={() => picker.current?.click()}>Choose a file</button>
          <input
            ref={picker}
            type="file"
            hidden
            aria-label="Log file"
            onChange={(e) => {
              const file = e.target.files?.[0]
              e.target.value = ''
              if (file) void run(file)
            }}
          />
          <button className="link" disabled={busy} onClick={() => run(new File([sample], 'Sample log'))}>Try a sample log</button>
          <label className="ai-toggle" title={health?.ai_enabled ? undefined : 'Set OLLAMA_MODEL on the server to use this'}>
            <input type="checkbox" checked={useAi} disabled={!health?.ai_enabled} onChange={(e) => setUseAi(e.target.checked)} />
            Add an AI summary{health && !health.ai_enabled && ' (not set up)'}
          </label>
        </div>
        <p className="muted">
          Logs are checked in memory and not saved. Common passwords, keys and email formats are hidden in the results.
        </p>
      </section>

      {error && <p role="alert" className="error">{error}</p>}
      {result && <Results key={result.name + result.report.lines} report={result.report} name={result.name} />}
    </main>
  )
}
