// The frame's small helpers: remembered density and the tour's steps.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseDensity, nextDensity } from '../static/assets/js/lib/viz.js';

test('density: closed vocabulary', () => {
  assert.equal(parseDensity('compact'), 'compact');
  assert.equal(parseDensity('x" onload="'), 'comfortable');
  assert.equal(nextDensity('compact'), 'comfortable');
  assert.equal(nextDensity(null), 'compact');
});

test('tour: steps filtered to visible targets; key is fixed', async () => {
  const { tourStepsFor, TOUR_KEY } = await import('../static/assets/js/lib/viz.js');
  const steps = [{ target: '.a' }, { target: '.b' }, null, { target: 3 }];
  assert.deepEqual(tourStepsFor(steps, (s) => s === '.b'), [{ target: '.b' }]);
  assert.equal(TOUR_KEY, 'aegismesh.tour');
});
