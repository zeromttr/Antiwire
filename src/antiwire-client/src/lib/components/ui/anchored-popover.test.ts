import { describe, expect, test } from 'bun:test';
import { placePopover } from './anchored-popover';

const viewport = { width: 1100, height: 650, top: 0 };
const field = { top: 100, bottom: 132, left: 200, right: 620, width: 420 };
const start = { align: 'start', gap: 6, overhang: 0, prefer: 'below' } as const;

function at(top: number) {
  return { ...field, top, bottom: top + 32 };
}

describe('placePopover', () => {
  test('opens below when it fits, as tall as the room left there', () => {
    expect(placePopover(field, { width: 300, height: 200 }, viewport, start)).toEqual({
      side: 'below',
      top: 138,
      left: 200,
      maxHeight: 650 - 132 - 6 - 8,
    });
  });

  test('opens above when it does not fit below and above has more room', () => {
    const placed = placePopover(at(500), { width: 300, height: 200 }, viewport, start);
    expect(placed).toEqual({ side: 'above', bottom: 650 - 500 + 6, left: 200, maxHeight: 486 });
  });

  test('stays below when it fits nowhere but below has the more room', () => {
    const placed = placePopover(at(250), { width: 300, height: 600 }, viewport, start);
    expect(placed.side).toBe('below');
    expect(placed.maxHeight).toBe(650 - 282 - 6 - 8);
  });

  test('opens above when it prefers to and fits there, below when it does not', () => {
    const above = { ...start, prefer: 'above' } as const;
    expect(placePopover(at(400), { width: 300, height: 200 }, viewport, above).side).toBe('above');
    expect(placePopover(at(120), { width: 300, height: 200 }, viewport, above).side).toBe('below');
  });

  test('leaves the title bar clear', () => {
    const above = { ...start, prefer: 'above' } as const;
    const size = { width: 300, height: 300 };
    expect(placePopover(at(330), size, viewport, above).side).toBe('above');
    const belowTitleBar = { ...viewport, top: 48 };
    const placed = placePopover(at(330), size, belowTitleBar, above);
    expect(placed.side).toBe('below');
    expect(placePopover(at(500), size, belowTitleBar, above).maxHeight).toBe(500 - 6 - 48 - 8);
  });

  test('keeps the side it is given', () => {
    const placed = placePopover(at(500), { width: 300, height: 100 }, viewport, {
      ...start,
      side: 'above',
    });
    expect(placed.side).toBe('above');
  });

  test('stretch is as wide as its anchor', () => {
    const placed = placePopover(field, { width: 120, height: 100 }, viewport, {
      ...start,
      align: 'stretch',
    });
    expect(placed.left).toBe(200);
    expect(placed.width).toBe(420);
  });

  test('end lines up with the right edge, plus the overhang', () => {
    const placed = placePopover(field, { width: 168, height: 100 }, viewport, {
      ...start,
      align: 'end',
      gap: 8,
      overhang: 4,
    });
    expect(placed.left).toBe(620 + 4 - 168);
    expect(placed.width).toBeUndefined();
  });

  test('center sits under the middle of its anchor', () => {
    const placed = placePopover(field, { width: 240, height: 100 }, viewport, {
      ...start,
      align: 'center',
    });
    expect(placed.left).toBe(200 + (420 - 240) / 2);
  });

  test('moves sideways to stay inside the window', () => {
    const nearRight = { ...field, left: 900, right: 1000, width: 100 };
    expect(placePopover(nearRight, { width: 520, height: 100 }, viewport, start).left).toBe(
      1100 - 8 - 520,
    );
    const nearLeft = { ...field, left: 2, right: 102, width: 100 };
    expect(
      placePopover(nearLeft, { width: 300, height: 100 }, viewport, { ...start, align: 'end' })
        .left,
    ).toBe(8);
  });
});
