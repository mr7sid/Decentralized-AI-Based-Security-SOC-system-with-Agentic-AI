import { ResponsiveContainer, Tooltip } from 'recharts'
import { ChartNoAxesCombined } from 'lucide-react'
import { EmptyState } from './ui'

// Shared Recharts styling; series are supplied by stored API records.
export const chartTheme = {
  grid: 'var(--border)', tick: { fill: 'var(--text-secondary)', fontSize: 11 },
  colors: ['var(--series-authentication)', 'var(--series-network)', 'var(--series-web)'],
}

export function ChartTooltipContent({ active, payload, label, labelFormatter }) {
  if (!active || !payload?.length) return null
  return <div className="chart-tooltip"><p className="mono">{labelFormatter ? labelFormatter(label) : label}</p>{payload.map(item => <div key={item.dataKey}>
    <span className="chart-tooltip-key"><i style={{ background: item.color || 'var(--accent)' }} aria-hidden="true" />{item.name}</span><strong className="mono">{item.value}</strong></div>)}</div>
}

export function SocTooltip(props) {
  return <Tooltip content={<ChartTooltipContent />} cursor={{ stroke: 'var(--border)' }} {...props} />
}

export default function ChartFrame({ children, description = 'Time-series activity will appear here when stored records are connected.' }) {
  return <div className="chart-frame">{children ? <ResponsiveContainer width="100%" height="100%">{children}</ResponsiveContainer>
    : <EmptyState icon={ChartNoAxesCombined} title="Activity view ready" description={description} compact />}</div>
}
