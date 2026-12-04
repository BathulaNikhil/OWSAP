// SAST-lite clean fixture: DOM textContent instead of sinks.

function render(el, text) {
  el.textContent = text;
  const items = [1, 2, 3].map((n) => n * 2);
  return items.join(",");
}
