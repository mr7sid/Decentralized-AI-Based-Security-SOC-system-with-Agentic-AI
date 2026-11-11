import { useEffect, useId, useRef } from 'react'
import { createPortal } from 'react-dom'
import { AlertCircle, ArrowLeft, ArrowRight, ChevronDown, Search, X } from 'lucide-react'

export function Button({ children, variant = 'secondary', className = '', icon: Icon, ...props }) {
  return <button className={`button button-${variant} ${className}`} {...props}>
    {Icon && <Icon size={15} aria-hidden="true" />}<span>{children}</span>
  </button>
}

export function IconButton({ label, children, ...props }) {
  return <button className="icon-button" aria-label={label} title={label} {...props}>{children}</button>
}

export function Badge({ children, tone = 'neutral', dot = false }) {
  return <span className={`badge badge-${tone}`}>{dot && <span className="status-dot" aria-hidden="true" />}{children}</span>
}

export function SeverityBadge({ severity }) {
  const tones = { CRITICAL: 'critical', HIGH: 'high', MEDIUM: 'warning', LOW: 'success' }
  return <Badge tone={tones[severity] || 'neutral'} dot>{severity || 'Unknown'}</Badge>
}

export function RiskIndicator({ score }) {
  const value = typeof score === 'number' && Number.isFinite(score) ? Math.min(100, Math.max(0, score)) : null
  const level = value >= 80 ? 'critical' : value >= 60 ? 'high' : value >= 30 ? 'warning' : 'success'
  return <span className="risk-indicator" aria-label={value === null ? 'Risk score unavailable' : `Risk score ${value} out of 100`}>
    <span className={`risk-track tone-${value === null ? 'neutral' : level}`}><span style={{ width: `${value ?? 0}%` }} /></span>
    <span className="mono">{value === null ? '—' : value}</span>
  </span>
}

export function Card({ title, eyebrow, subtitle, action, children, className = '', ...props }) {
  const id = useId()
  return <section className={`panel ${className}`} aria-labelledby={title ? id : undefined} {...props}>
    {title && <div className="panel-heading"><div>{eyebrow && <p className="eyebrow">{eyebrow}</p>}
      <h2 id={id}>{title}</h2>{subtitle && <p className="panel-subtitle">{subtitle}</p>}</div>{action}</div>}
    {children}
  </section>
}

export function Select({ label, children, className = '', ...props }) {
  const id = useId()
  return <div className={`select-wrap ${className}`}><label className="sr-only" htmlFor={id}>{label}</label>
    <select id={id} {...props}>{children}</select><ChevronDown size={14} aria-hidden="true" /></div>
}

export function SearchInput({ label, ...props }) {
  const id = useId()
  return <div className="search-field"><Search size={16} aria-hidden="true" /><label className="sr-only" htmlFor={id}>{label}</label>
    <input id={id} type="search" {...props} /></div>
}

export function EmptyState({ icon: Icon, title, description, action, compact = false }) {
  return <div className={`empty-state ${compact ? 'empty-compact' : ''}`}><span className="empty-icon"><Icon size={22} strokeWidth={1.4} aria-hidden="true" /></span>
    <h3>{title}</h3><p>{description}</p>{action}</div>
}

export function ErrorState({ message, onRetry }) {
  return <div className="error-state" role="alert"><AlertCircle size={19} aria-hidden="true" /><div><h3>Unable to load this view</h3>
    <p>{message}</p></div>{onRetry && <Button onClick={onRetry}>Try again</Button>}</div>
}

export function Skeleton({ lines = 3 }) {
  return <div className="skeleton-group" role="status" aria-label="Loading data"><span className="sr-only">Loading data</span>
    {Array.from({ length: lines }, (_, index) => <div key={index} className="skeleton" style={{ width: index === lines - 1 ? '64%' : '100%' }} />)}</div>
}

export function DataTable({ columns, rows = [], rowKey = 'id', empty, onRowClick }) {
  return <div className="table-scroll" tabIndex={0} role="region" aria-label="Scrollable data table">
    <p className="table-scroll-hint">Scroll horizontally to review all columns.</p>
    <table><thead><tr>{columns.map(column => <th key={column.key} scope="col" aria-sort={column.sortDirection} className={column.align === 'right' ? 'text-right' : ''}>{column.renderHeader ? column.renderHeader() : column.label}</th>)}</tr></thead>
      <tbody>{rows.map(row => <tr key={row[rowKey]} onClick={onRowClick ? event => { if (!event.target.closest('a,button,input,select,summary') && !window.getSelection()?.toString()) onRowClick(row) } : undefined}>{columns.map(column => <td key={column.key} data-label={column.label} className={`${column.mono ? 'mono' : ''} ${column.align === 'right' ? 'text-right' : ''}`}>
        {column.render ? column.render(row[column.key], row) : row[column.key] ?? '—'}</td>)}</tr>)}
        {!rows.length && <tr><td colSpan={columns.length} className="empty-cell">{empty}</td></tr>}
      </tbody></table>
  </div>
}

export function Pagination({ page = 1, pageSize = 25, total = null, onPageChange }) {
  const pages = total === null ? null : Math.ceil(total / pageSize)
  return <div className="pagination"><span>{total === null ? 'Record count unavailable' : `${total.toLocaleString()} records`}</span>
    <div><IconButton label="Previous page" disabled={total === null || page <= 1} onClick={() => onPageChange?.(page - 1)}><ArrowLeft size={15} /></IconButton>
      <span className="page-count">{pages === null ? 'Page — of —' : pages === 0 ? 'No pages' : `Page ${page} of ${pages}`}</span>
      <IconButton label="Next page" disabled={pages === null || page >= pages} onClick={() => onPageChange?.(page + 1)}><ArrowRight size={15} /></IconButton></div>
  </div>
}

export function Dialog({ title, children, onClose, restoreFocusTo, className = '' }) {
  const id = useId()
  const box = useRef(null)
  const closeRef = useRef(onClose)
  closeRef.current = onClose
  useEffect(() => {
    const previous = document.activeElement
    const overflow = document.body.style.overflow
    document.body.style.overflow = 'hidden'
    const content = box.current
    const focusable = () => [...content.querySelectorAll('button:not([disabled]), a[href], input:not([disabled]), select:not([disabled]), [tabindex="0"]')].filter(el => el.getClientRects().length)
    ;(focusable()[0] || content).focus()
    const keyboard = event => {
      if (event.key === 'Escape') closeRef.current()
      if (event.key !== 'Tab') return
      const items = focusable(), first = items[0], last = items.at(-1)
      if (!items.length) { event.preventDefault(); content.focus() }
      else if (!content.contains(document.activeElement)) { event.preventDefault(); (event.shiftKey ? last : first).focus() }
      else if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus() }
      else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus() }
    }
    // Disabling an in-flight action can move focus to document.body. Modal
    // Escape and Tab handling must continue to work in that state.
    document.addEventListener('keydown', keyboard)
    return () => {
      document.removeEventListener('keydown', keyboard)
      document.body.style.overflow = overflow
      // React must remove background inertness before the trigger can focus.
      requestAnimationFrame(() => (restoreFocusTo?.current || previous)?.focus())
    }
  }, [])
  return createPortal(<div className={`dialog-backdrop ${className}`} onMouseDown={event => { if (event.target === event.currentTarget) onClose() }}>
    <div ref={box} className="dialog" role="dialog" aria-modal="true" aria-labelledby={id} tabIndex={-1}>
      <div className="dialog-heading"><h2 id={id}>{title}</h2><IconButton label="Close dialog" onClick={onClose}><X size={18} /></IconButton></div>{children}
    </div></div>, document.body)
}
