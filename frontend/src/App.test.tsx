import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import App from './App'
import type { Report } from './api'
import { formatDuration, formatTime, niceMax } from './format'

const report: Report = {
  lines: 1200,
  entries: 1100,
  truncated: true,
  levels: { INFO: 1000, WARNING: 20, ERROR: 70, CRITICAL: 10 },
  issue_count: 2,
  issues: [
    {
      id: 'disk-full', title: 'Disk full', category: 'Disk', severity: 'critical', count: 9,
      first_seen: '2026-03-01T10:00:00+00:00', last_seen: '2026-03-01T11:00:00+00:00',
      samples: [{ line: 4, text: '<img src=x onerror=alert(1)>' }], steps: ['Free some space.'],
    },
    {
      id: 'not-found', title: 'Pages not found', category: 'Application', severity: 'low', count: 1,
      first_seen: null, last_seen: null, samples: [{ line: 8, text: 'HTTP 404' }], steps: ['Fix links.'],
    },
  ],
  anomalies: [{ kind: 'spike', severity: 'high', title: 'Error spike', at: null, detail: '40 errors.' }],
  timeline: [
    { start: '2026-03-01T10:00:00+00:00', total: 10, errors: 3, warnings: 2 },
    { start: '2026-03-01T10:01:00+00:00', total: 5, errors: 0, warnings: 0 },
  ],
  bucket_seconds: 60,
  ai: { status: 'ok', text: 'The disk filled up.' },
}

const health = { ai_enabled: true, max_upload_mb: 1 }
const fetchMock = vi.fn()

function reply(body: unknown, status = 200) {
  return Promise.resolve(new Response(JSON.stringify(body), { status }))
}

beforeEach(() => {
  fetchMock.mockReset()
  fetchMock.mockImplementation((path: string) => reply(path === '/api/health' ? health : report))
  vi.stubGlobal('fetch', fetchMock)
})
afterEach(cleanup)

async function analyzeText() {
  render(<App />)
  await waitFor(() => expect((screen.getByRole('checkbox') as HTMLInputElement).disabled).toBe(false))
  await userEvent.click(screen.getByRole('checkbox'))
  await userEvent.type(screen.getByLabelText('Log text'), 'ERROR disk full')
  await userEvent.click(screen.getByRole('button', { name: 'Analyze text' }))
  await screen.findByText('2 problems found')
}

test('sends the text and shows the report', async () => {
  await analyzeText()
  const form = fetchMock.mock.calls.at(-1)![1].body as FormData
  expect(form.get('use_ai')).toBe('true')
  expect(await (form.get('file') as File).text()).toBe('ERROR disk full')
  expect(screen.getByText(/1,200 lines, 80 errors/).textContent).toContain('only the first part')
  expect(screen.getByText('The disk filled up.')).toBeTruthy()
  expect(screen.getByText('Error spike')).toBeTruthy()
})

test('shows log content as text, never as HTML', async () => {
  await analyzeText()
  expect(screen.getByText('<img src=x onerror=alert(1)>')).toBeTruthy()
  expect(document.querySelector('img')).toBeNull()
})

test('filters problems by severity and text', async () => {
  await analyzeText()
  await userEvent.selectOptions(screen.getByLabelText('Severity'), 'low')
  expect(screen.queryByText('Disk full')).toBeNull()
  expect(screen.getByText('Pages not found')).toBeTruthy()
  await userEvent.type(screen.getByLabelText('Search problems'), 'zzz')
  expect(screen.getByText('No problems match these filters.')).toBeTruthy()
})

test('timeline shows a tooltip and an equal table', async () => {
  await analyzeText()
  const chart = screen.getByRole('img')
  fireEvent.mouseEnter(chart.querySelector('rect')!)
  expect(screen.getByText('3 errors')).toBeTruthy()
  fireEvent.mouseLeave(chart.parentElement!)
  expect(screen.queryByText('3 errors')).toBeNull()
  expect(within(screen.getByRole('table')).getAllByRole('row')).toHaveLength(3)
})

test('downloads the report', async () => {
  await analyzeText()
  URL.createObjectURL = vi.fn(() => 'blob:x')
  URL.revokeObjectURL = vi.fn()
  const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
  await userEvent.click(screen.getByRole('button', { name: 'Download report' }))
  expect(click).toHaveBeenCalledOnce()
  expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:x')
})

test('refuses files over the limit without uploading them', async () => {
  render(<App />)
  await waitFor(() => expect((screen.getByRole('checkbox') as HTMLInputElement).disabled).toBe(false))
  await userEvent.upload(screen.getByLabelText('Log file'), new File(['a'.repeat(1024 * 1024 + 1)], 'big.log'))
  expect(screen.getByRole('alert').textContent).toContain('larger than 1 MB')
  expect(fetchMock).toHaveBeenCalledTimes(1)
})

test('accepts a dropped file', async () => {
  render(<App />)
  const area = screen.getByLabelText('Log text').parentElement!
  fireEvent.dragOver(area)
  expect(area.className).toContain('dragging')
  fireEvent.dragLeave(area)
  fireEvent.drop(area, { dataTransfer: { files: [new File(['x'], 'drop.log')] } })
  expect(await screen.findByText(/drop.log/)).toBeTruthy()
})

test('shows server errors', async () => {
  fetchMock.mockImplementation((path: string) =>
    path === '/api/health' ? reply({ ...health, ai_enabled: false }) : reply({ detail: 'The log is empty.' }, 422),
  )
  render(<App />)
  expect(await screen.findByText(/not set up/)).toBeTruthy()
  await userEvent.click(screen.getByRole('button', { name: 'Try a sample log' }))
  expect((await screen.findByRole('alert')).textContent).toBe('The log is empty.')
})

test('explains when the backend is not running', async () => {
  fetchMock.mockRejectedValue(new TypeError('failed'))
  render(<App />)
  expect((await screen.findByRole('alert')).textContent).toContain('backend is running')
})

test('formatting helpers', () => {
  expect(formatTime('2026-03-01T10:00:05+00:00', false)).toBe('10:00:05')
  expect(formatTime(null)).toBe('No time given')
  expect([1, 30, 60, 300, 3600, 86400].map(formatDuration)).toEqual(['second', '30 seconds', 'minute', '5 minutes', 'hour', 'day'])
  expect([0, 5, 37, 100, 900].map(niceMax)).toEqual([4, 6, 40, 100, 1000])
})
