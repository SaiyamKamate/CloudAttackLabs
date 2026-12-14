// A cloud with a target in it. public/favicon.svg is the same drawing.
export default function Brand() {
  return (
    <>
      <svg className="brand-mark" viewBox="0 0 32 32" aria-hidden="true">
        <path className="brand-cloud" d="M9 27a7.5 7.5 0 0 1-1.2-14.9 9.5 9.5 0 0 1 18.2 1.6A6.8 6.8 0 0 1 24.6 27Z" />
        <circle className="brand-ring" cx="16.5" cy="18" r="4.9" />
        <circle className="brand-dot" cx="16.5" cy="18" r="1.7" />
      </svg>
      <span className="brand-name">CloudAttackLab</span>
    </>
  )
}
