/** A pane's placeholder while its data loads (#391): a few bars in the shape of
 *  rows, with the word "Loading" for a screen reader. */
export function PaneSkeleton() {
  return (
    <div className="flex flex-col gap-2" role="status">
      <span className="sr-only">Loading…</span>
      {['w-1/3', 'w-full', 'w-full', 'w-2/3'].map((width, index) => (
        <div
          aria-hidden="true"
          className={`h-10 animate-pulse rounded-lg bg-panel-strong motion-reduce:animate-none ${width}`}
          key={index}
        />
      ))}
    </div>
  )
}
