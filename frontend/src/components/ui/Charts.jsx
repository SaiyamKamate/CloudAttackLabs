import { useState } from 'react'
import { SERIES_COLOURS } from '../../lib/colours.js'
import { useWidth } from '../../lib/hooks.js'

// Small SVG/CSS charts. They only draw the numbers they are given; every
// caller computes those numbers from backend responses.

const words = (series) => series.replaceAll('_', ' ')

// Stacked vertical bars with a tooltip per bar. buckets: [{ label, values: { series: count } }]
export function StackedBarChart({ buckets, series, height = 180, unit = 'items' }) {
  const [boxRef, width] = useWidth()
  const [hover, setHover] = useState(null)
  const pad = { top: 8, right: 4, bottom: 24, left: 32 }
  const innerW = width - pad.left - pad.right
  const innerH = height - pad.top - pad.bottom
  const totals = buckets.map((b) => series.reduce((sum, s) => sum + (b.values[s] || 0), 0))
  const max = Math.max(2, ...totals)
  const top = max % 2 ? max + 1 : max // keeps the middle gridline a whole number
  const step = innerW / Math.max(1, buckets.length)
  const barW = Math.max(3, Math.min(24, step * 0.7))
  // As many labels as fit: dates with times are about 90px, clock times 50px.
  const labelW = (buckets[0]?.label.length ?? 0) > 8 ? 110 : 60
  const labelEvery = Math.max(1, Math.ceil(labelW / step))
  const base = pad.top + innerH
  const active = hover !== null ? buckets[hover] : null
  const tipX = hover !== null ? pad.left + (hover + 0.5) * step : 0

  return (
    <div className="chart-box" ref={boxRef} onMouseLeave={() => setHover(null)}>
      <svg className="chart" width={width} height={height} viewBox={`0 0 ${width} ${height}`} role="img"
        aria-label={`${totals.reduce((a, b) => a + b, 0)} ${unit} over time by ${series.map(words).join(', ')}`}>
        {buckets.map((bucket, i) => (
          <rect key={bucket.start ?? i} className={`hit${hover === i ? ' on' : ''}`} x={pad.left + i * step} y={pad.top}
            width={step} height={innerH} onMouseEnter={() => setHover(i)} />
        ))}
        {[top / 2, top].map((t) => {
          const y = base - (t / top) * innerH
          return (
            <g key={t} pointerEvents="none">
              <line className="gridline" x1={pad.left} x2={width - pad.right} y1={y} y2={y} />
              <text x={pad.left - 8} y={y + 4} textAnchor="end">{t}</text>
            </g>
          )
        })}
        <text x={pad.left - 8} y={base + 4} textAnchor="end">0</text>
        {buckets.map((bucket, i) => {
          let y = base
          const x = pad.left + i * step + (step - barW) / 2
          const showLabel = i % labelEvery === 0 && pad.left + i * step + labelW - 20 < width
          return (
            <g key={bucket.start ?? i} pointerEvents="none">
              {series.map((s) => {
                const value = bucket.values[s] || 0
                if (!value) return null
                const h = (value / top) * innerH
                y -= h
                return <rect key={s} x={x} y={y} width={barW} height={Math.max(2, h - 2)} fill={SERIES_COLOURS[s] || 'var(--accent)'} rx="1" />
              })}
              {showLabel && <text x={pad.left + i * step} y={height - 6}>{bucket.label}</text>}
            </g>
          )
        })}
        <line className="axis" x1={pad.left} x2={width - pad.right} y1={base} y2={base} />
      </svg>
      {active && totals[hover] > 0 && (
        <div className="chart-tip" style={tipX < width / 2 ? { left: tipX + step / 2 + 6 } : { right: width - tipX + step / 2 + 6 }}>
          <div className="chart-tip-title">{active.label}</div>
          {series.filter((s) => active.values[s]).map((s) => (
            <div key={s} className="chart-tip-row">
              <span className="legend-item"><span className="legend-swatch" style={{ background: SERIES_COLOURS[s] }} /><span className="cap">{words(s)}</span></span>
              <b>{active.values[s]}</b>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

export function Legend({ items }) {
  return (
    <div className="legend">
      {items.map((item) => (
        <span key={item.label} className="legend-item">
          <span className="legend-swatch" style={{ background: item.colour }} />
          <span className="cap">{item.label}</span>
          {item.value !== undefined && <span className="num-text strong">{item.value}</span>}
        </span>
      ))}
    </div>
  )
}

// Horizontal bars, each labelled with its value. items: [{ key, label, value, colour, title }];
// `label` may be an element. With `total`, the share of it is shown too.
export function HBarList({ items, total }) {
  const max = Math.max(1, ...items.map((i) => i.value))
  return (
    <div className="hbars">
      {items.map((item) => (
        <div className="hbar" key={item.key ?? item.label}>
          <span className="hbar-label" title={item.title}>{item.label}</span>
          <span className="hbar-track">
            <span className="hbar-fill" style={{ width: `${(item.value / max) * 100}%`, background: item.colour || 'var(--accent)' }} />
          </span>
          <span className="hbar-value">
            {item.value}
            {total ? <span className="dim small"> · {Math.round((item.value / total) * 100)}%</span> : null}
          </span>
        </div>
      ))}
    </div>
  )
}

// One horizontal bar per row, split by series as parts of that row's own total.
// rows: [{ key, label, total, values: { series: count } }]
export function SplitBarList({ rows, series }) {
  return (
    <div className="hbars">
      {rows.map((row) => (
        <div className="hbar" key={row.key}>
          <span className="hbar-label" title={row.label}>{row.label}</span>
          <span className="hbar-track">
            {series.filter((s) => row.values[s]).map((s) => (
              <span key={s} className="hbar-fill" title={`${words(s)}: ${row.values[s]}`}
                style={{ flex: row.values[s], background: SERIES_COLOURS[s] }} />
            ))}
          </span>
          <span className="hbar-value">{row.total}</span>
        </div>
      ))}
    </div>
  )
}
