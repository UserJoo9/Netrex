export function pageCount(total, size) {
  return Math.max(1, Math.ceil(total / size));
}

export function pageSlice(list, page, size) {
  const pages = pageCount(list.length, size);
  const p = Math.min(Math.max(1, page), pages);
  return list.slice((p - 1) * size, p * size);
}
