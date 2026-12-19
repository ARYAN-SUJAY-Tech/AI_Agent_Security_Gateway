// Types the headline once, behind a blinking cursor. The whole sentence stays
// in the page, so nothing moves and screen readers get it at once.
(() => {
  const title = document.querySelector(".hero h1");
  if (matchMedia("(prefers-reduced-motion: reduce)").matches) return;
  const text = title.textContent;
  const typed = document.createElement("span");
  const rest = document.createElement("span");
  rest.className = "rest";
  title.replaceChildren(typed, rest);
  let length = 0;
  const step = () => {
    typed.textContent = text.slice(0, length);
    rest.textContent = text.slice(length);
    title.classList.toggle("typing", length < text.length);
    if (length++ < text.length) setTimeout(step, text[length - 2] === " " ? 110 : 45 + Math.random() * 40);
  };
  step();
})();
