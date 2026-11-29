import test from "node:test";
import assert from "node:assert/strict";
import { pageCount, pageSlice } from "./pager.js";

const range = (n) => Array.from({ length: n }, (_, i) => i);

test("50k-item list: page 1 yields exactly 50 rows", () => {
  const list = range(50000);
  assert.equal(pageSlice(list, 1, 50).length, 50);
  assert.deepEqual(pageSlice(list, 1, 50), range(50));
});

test("page 2 starts at index 50", () => {
  assert.deepEqual(pageSlice(range(125), 2, 50), range(125).slice(50, 100));
});

test("last page is partial: 125 items -> 3 pages, page 3 -> 25 rows", () => {
  assert.equal(pageCount(125, 50), 3);
  assert.equal(pageSlice(range(125), 3, 50).length, 25);
  assert.deepEqual(pageSlice(range(125), 3, 50), range(125).slice(100, 125));
});

test("page below 1 clamps to page 1", () => {
  assert.deepEqual(pageSlice(range(120), 0, 50), range(50));
  assert.deepEqual(pageSlice(range(120), -5, 50), range(50));
});

test("page above max clamps to the last page", () => {
  assert.deepEqual(pageSlice(range(125), 999, 50), range(125).slice(100, 125));
});

test("empty list slices to [] and counts as 1 page", () => {
  assert.deepEqual(pageSlice([], 1, 50), []);
  assert.equal(pageCount(0, 50), 1);
});

test("50 items fit on a single page", () => {
  assert.equal(pageCount(50, 50), 1);
  assert.equal(pageSlice(range(50), 1, 50).length, 50);
});
