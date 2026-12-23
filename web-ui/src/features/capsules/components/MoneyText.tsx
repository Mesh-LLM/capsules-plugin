/** An amount as `amountText` writes it: the recorded unit first, the other
 *  beside it in grey (#424). */
export function MoneyText({ text }: { text: string }) {
  const [recorded, ...rest] = text.split(' · ')
  return (
    <>
      {recorded}
      {rest.length > 0 ? <span className="font-normal text-fg-faint"> · {rest.join(' · ')}</span> : null}
    </>
  )
}
