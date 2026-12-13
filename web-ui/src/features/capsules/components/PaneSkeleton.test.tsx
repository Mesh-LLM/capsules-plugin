import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'

import { PaneSkeleton } from '@/features/capsules/components/PaneSkeleton'

describe('PaneSkeleton (#391)', () => {
  it('says it is loading to a screen reader and hides its bars from it', () => {
    render(<PaneSkeleton />)

    const status = screen.getByRole('status')
    expect(status).toHaveTextContent('Loading…')
    const bars = status.querySelectorAll('[aria-hidden="true"]')
    expect(bars).toHaveLength(4)
  })
})
