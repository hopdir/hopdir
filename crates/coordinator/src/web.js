// The one script of the server's pages, only on the page that approves a
// device. Without it the page works the same and has no "Close this tab".
"use strict";

// A browser lets a page close its tab only while the tab has shown nothing
// else. So the answer to Approve takes this page's place, instead of being a
// second page in the tab's history.
document.addEventListener("submit", async (e) => {
  const form = e.target;
  if (form.method !== "post" || !e.submitter || form.dataset.plain) return;
  e.preventDefault();
  const data = new URLSearchParams(new FormData(form));
  data.set(e.submitter.name, e.submitter.value);
  const buttons = form.querySelectorAll("button");
  buttons.forEach((b) => (b.disabled = true));
  try {
    const r = await fetch(form.action, { method: "POST", body: data });
    if (r.redirected) return location.replace(r.url);
    const next = new DOMParser().parseFromString(await r.text(), "text/html");
    document.title = next.title;
    document.body.replaceChildren(...next.body.childNodes);
    history.replaceState(null, "", "/activate");
    offerToClose();
  } catch {
    // The next press sends the form the plain way.
    form.dataset.plain = "1";
    buttons.forEach((b) => (b.disabled = false));
  }
});

function offerToClose() {
  const button = document.getElementById("close");
  if (!button) return;
  button.hidden = false;
  button.addEventListener("click", async () => {
    button.disabled = true;
    if (!matchMedia("(prefers-reduced-motion: reduce)").matches) {
      await turnToDust().catch(() => {});
    }
    window.close();
    // Still here: the browser keeps the tab, as after signing in with Google.
    setTimeout(() => {
      const p = document.createElement("p");
      p.className = "gone";
      p.setAttribute("role", "status");
      p.textContent = "All done. Your browser keeps this tab open, so close it yourself.";
      document.body.replaceChildren(p);
    }, 400);
  });
}

// The page falls apart into dust from left to right. Every grain belongs to
// one of the layers; each layer is a copy of the page that shows only its own
// grains and drifts away on its own. Done when almost nothing is left.
async function turnToDust() {
  const LAYERS = 32;
  const parts = [...document.body.children];
  const boxes = parts.map((el) => el.getBoundingClientRect());
  const main = document.querySelector("main").getBoundingClientRect();
  const pad = 30; // the button's glow
  const left = Math.floor(main.left - pad);
  const top = Math.floor(Math.min(...boxes.map((b) => b.top)) - pad);
  const width = Math.ceil(main.width + 2 * pad);
  const height = Math.ceil(Math.max(...boxes.map((b) => b.bottom)) + pad - top);

  const masks = Array.from({ length: LAYERS }, () => new ImageData(width, height));
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const at = (x / width) * 0.7 + Math.random() * 0.3;
      masks[Math.floor(at * LAYERS)].data[(y * width + x) * 4 + 3] = 255;
    }
  }
  const canvas = document.createElement("canvas");
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext("2d");
  const urls = masks.map((m) => {
    ctx.putImageData(m, 0, 0);
    return canvas.toDataURL();
  });
  // Loaded before they are used, or the page would blink.
  await Promise.all(urls.map((src) => Object.assign(new Image(), { src }).decode()));

  const dust = document.createElement("div");
  dust.className = "dust";
  dust.inert = true;
  const layers = urls.map((url) => {
    const layer = document.createElement("div");
    layer.style.cssText = `left:${left}px;top:${top}px;width:${width}px;height:${height}px`;
    layer.style.maskImage = layer.style.webkitMaskImage = `url(${url})`;
    parts.forEach((el, i) => {
      const copy = el.cloneNode(true);
      const b = boxes[i];
      copy.style.cssText = `position:absolute;margin:0;max-width:none;left:${b.left - left}px;top:${b.top - top}px;width:${b.width}px`;
      layer.append(copy);
    });
    dust.append(layer);
    return layer;
  });
  document.body.append(dust);
  parts.forEach((el) => (el.style.visibility = "hidden"));

  const some = (from, to) => from + Math.random() * (to - from);
  const last = layers.map((layer, i) =>
    layer.animate(
      [
        { transform: "none", opacity: 1, filter: "blur(0)" },
        {
          transform: `translate(${some(50, 150)}px, ${some(-130, -20)}px) rotate(${some(-9, 9)}deg)`,
          opacity: 0,
          filter: "blur(1.5px)",
        },
      ],
      { duration: 1100, delay: i * 45, easing: "cubic-bezier(.4, 0, .8, .6)", fill: "both" },
    ),
  ).at(-1);
  // A timer too: animations stand still in a tab that is not in front.
  await Promise.race([last.finished, new Promise((r) => setTimeout(r, 31 * 45 + 1000))]);
}

offerToClose();
