// "12 of 40" at the end of a filter row, with a way back to everything.
export default function FilterCount({ shown, total, onClear }) {
  return (
    <span className="filter-count">
      {onClear && <button className="link-btn" onClick={onClear}>Clear filters</button>}
      {shown} of {total}
    </span>
  )
}
