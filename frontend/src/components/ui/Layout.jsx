import { AlertTriangle, ArrowLeft, CheckCircle2, Info, RefreshCw, XOctagon } from 'lucide-react'

// The one title of a page. `back` ({ label, href } or { label, onClick }) is for
// detail pages; `status` is a line of badges under the title.
export function PageHeader({ title, subtitle, status, actions, back }) {
  return (
    <>
      {back && (back.href
        ? <a className="back-link" href={back.href}><ArrowLeft size={14} />{back.label}</a>
        : <button className="back-link" onClick={back.onClick}><ArrowLeft size={14} />{back.label}</button>)}
      <div className="page-header">
        <div>
          <h1>{title}</h1>
          {subtitle && <div className="subtitle">{subtitle}</div>}
          {status && <div className="row page-header-status">{status}</div>}
        </div>
        {actions && <div className="page-header-actions">{actions}</div>}
      </div>
    </>
  )
}

export function RefreshButton({ onClick, refreshing = false, disabled = false, label = 'Refresh' }) {
  return (
    <button className="btn" onClick={onClick} disabled={refreshing || disabled}>
      <RefreshCw size={14} className={refreshing ? 'spin' : ''} /> {label}
    </button>
  )
}

export function Panel({ title, meta, actions, flush = false, children, className = '' }) {
  return (
    <section className={`panel ${className}`}>
      {(title || actions) && (
        <div className="panel-header">
          <h2>{title}{meta !== undefined && <span className="panel-meta">{meta}</span>}</h2>
          {actions && <div className="row">{actions}</div>}
        </div>
      )}
      <div className={`panel-body${flush ? ' flush' : ''}`}>{children}</div>
    </section>
  )
}

// Headline figures on one surface.
// items: [{ key, label, tone, value, text, sub, onClick, pressed }]. `tone` adds an icon
// for figures that need attention; `text` is for a word instead of a number.
export function MetricStrip({ items }) {
  return (
    <div className={`metrics of-${items.length}`}>
      {items.map((item) => {
        const Icon = item.tone && CALLOUT_ICONS[item.tone]
        const body = (
          <>
            <span className="metric-label">{item.label}{Icon && <Icon size={13} className={`tone-${item.tone}`} aria-hidden="true" />}</span>
            <span className={`metric-value${item.text ? ' text' : ''}${item.text && item.tone ? ` tone-${item.tone}` : ''}`}>{item.value}</span>
            <span className="metric-sub" title={typeof item.sub === 'string' ? item.sub : undefined}>{item.sub || ' '}</span>
          </>
        )
        return item.onClick
          ? <button key={item.key ?? item.label} className="metric" onClick={item.onClick} aria-pressed={item.pressed}>{body}</button>
          : <div key={item.key ?? item.label} className="metric">{body}</div>
      })}
    </div>
  )
}

const CALLOUT_ICONS = { crit: XOctagon, warn: AlertTriangle, info: Info, ok: CheckCircle2 }

export function Callout({ tone = 'info', title, children, action }) {
  const Icon = CALLOUT_ICONS[tone] || Info
  return (
    <div className={`callout ${tone}`}>
      <Icon size={15} />
      <div className="fill">
        {title && <div className="callout-title">{title}</div>}
        {children && <div>{children}</div>}
      </div>
      {action}
    </div>
  )
}

export function KeyValue({ rows }) {
  return (
    <dl className="kv">
      {rows.filter(Boolean).map(([label, value]) => (
        <div key={label} style={{ display: 'contents' }}>
          <dt>{label}</dt>
          <dd>{value ?? '—'}</dd>
        </div>
      ))}
    </dl>
  )
}

export function Tabs({ tabs, active, onChange, inset = false }) {
  return (
    <div className={`tabs${inset ? ' inset' : ''}`} role="tablist">
      {tabs.map((tab) => (
        <button
          key={tab.key}
          role="tab"
          aria-selected={active === tab.key}
          className={`tab${active === tab.key ? ' active' : ''}`}
          onClick={() => onChange(tab.key)}
        >
          {tab.label}
          {tab.count !== undefined && <span className="tab-count">{tab.count}</span>}
        </button>
      ))}
    </div>
  )
}

// One choice out of a few. options: [{ value, label, count }]
export function Segmented({ options, value, onChange, label }) {
  return (
    <div className="seg" role="group" aria-label={label}>
      {options.map((option) => (
        <button key={option.value} className={value === option.value ? 'active' : ''} aria-pressed={value === option.value}
          onClick={() => onChange(option.value)}>
          {option.label}
          {option.count !== undefined && <span className="count">{option.count}</span>}
        </button>
      ))}
    </div>
  )
}

export function SectionTitle({ children, right }) {
  return (
    <div className="row-between section-head">
      <h3 className="section-title">{children}</h3>
      {right}
    </div>
  )
}

// A labelled form control. `group` is for several controls under one label.
export function Field({ label, hint, children, group = false }) {
  const body = (
    <>
      {group ? <legend className="field-label">{label}</legend> : <span className="field-label">{label}</span>}
      {children}
      {hint && <span className="field-hint">{hint}</span>}
    </>
  )
  return group ? <fieldset className="field">{body}</fieldset> : <label className="field">{body}</label>
}

export function JsonBlock({ value, maxHeight }) {
  return <pre className="codeblock" style={maxHeight ? { maxHeight } : undefined}>{JSON.stringify(value, null, 2)}</pre>
}
