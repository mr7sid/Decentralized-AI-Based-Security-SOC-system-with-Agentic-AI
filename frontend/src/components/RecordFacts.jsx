/** Compact, consistently labelled stored facts. Zero and false remain visible. */
export default function RecordFacts({ items, className = '' }) {
  return <dl className={`record-facts ${className}`}>{items.map(([label, value, technical]) =>
    <div key={label}><dt>{label}</dt><dd className={technical ? 'mono' : undefined}>{value ?? 'Not recorded'}</dd></div>
  )}</dl>
}
