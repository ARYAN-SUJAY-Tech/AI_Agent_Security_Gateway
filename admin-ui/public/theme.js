// Runs before the page is drawn, so a saved theme never flashes.
try {
  const saved = localStorage.getItem("theme");
  if (saved === "light" || saved === "dark") document.documentElement.dataset.theme = saved;
} catch {
  // Storage is blocked: follow the system.
}
