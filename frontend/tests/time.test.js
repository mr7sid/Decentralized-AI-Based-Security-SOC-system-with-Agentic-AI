import { test } from 'node:test'
import assert from 'node:assert/strict'
import { pktTimestamp, pktInput, pktInputToUtc, utcTooltip } from '../src/services/time.js'
import { scopedRecordsPath, criticalIncidentCount } from '../src/services/commandCenter.js'
test('PKT display parses UTC and existing offsets once, independently of browser timezone', () => {
  const expected = '10 Nov 2026, 02:50 PM PKT'
  for (const value of ['2026-11-10T09:50:00Z', '2026-11-10T14:50:00+05:00', '2026-11-10T14:50:00+0500', '2026-11-10T09:50:00']) assert.equal(pktTimestamp(value), expected)
  assert.equal(pktTimestamp('2026-11-10T22:30:00Z'), '11 Nov 2026, 03:30 AM PKT')
  for (const value of [null, undefined, '', 'invalid']) assert.equal(pktTimestamp(value), 'Not available')
  assert.equal(utcTooltip('2026-11-10T14:50:00+05:00'), '2026-11-10 09:50:00 UTC')
})
test('PKT date inputs round-trip to UTC API instants, including midnight boundaries', () => {
  assert.equal(pktInput('2026-11-10T09:50:00Z'), '2026-11-10T14:50')
  assert.equal(pktInputToUtc('2026-11-10T14:50'), '2026-11-10T09:50:00.000Z')
  assert.equal(pktInputToUtc('2026-11-10T02:00'), '2026-11-09T21:00:00.000Z')
  assert.equal(pktInputToUtc('2026-02-30T12:00'), '')
  assert.equal(pktInputToUtc('invalid'), '')
  assert.equal(pktInputToUtc('0000-01-01T00:00'), '')
})
test('dashboard record links retain the selected UTC interval and existing filters', () => {
  const bounds = { from: '2026-11-09T09:00:00Z', to: '2026-11-10T09:00:00Z' }
  const url = new URL(scopedRecordsPath('/incidents?severity=CRITICAL', bounds), 'http://localhost')
  assert.equal(url.searchParams.get('severity'), 'CRITICAL')
  assert.equal(url.searchParams.get('range'), 'custom')
  assert.equal(url.searchParams.get('from'), bounds.from)
  assert.equal(url.searchParams.get('to'), bounds.to)
})
test('complete sparse severity maps mean zero for absent groups; unavailable maps never become zero', () => {
  assert.equal(criticalIncidentCount({ incidents: { by_severity: {} } }), 0)
  assert.equal(criticalIncidentCount({ incidents: { by_severity: { HIGH: 3 } } }), 0)
  assert.equal(criticalIncidentCount({ incidents: { by_severity: { CRITICAL: 2 } } }), 2)
  assert.equal(criticalIncidentCount({ incidents: {} }), null)
  assert.equal(criticalIncidentCount(null), null)
  assert.equal(criticalIncidentCount({ incidents: { by_severity: { CRITICAL: -1 } } }), null)
})
