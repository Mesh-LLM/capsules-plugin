import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'

import { PaneSkeleton } from '@/features/capsules/components/PaneSkeleton'

describe('PaneSkeleton (#391)', () => {
  it('says it is loading to a screen reader and hides its bars from it', () => {
    render(<PaneSkeleton />)

    const skeleton = screen.getByTestId('pane-skeleton')
    expect(skeleton).toHaveTextContent('Loading…')
    expect(skeleton.querySelectorAll('[aria-hidden="true"]')).toHaveLength(4)
  })
})
