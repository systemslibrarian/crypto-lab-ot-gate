/**
 * The exhibit strip underlines the exhibit being read: the last target whose top has reached
 * the place where a jump to it lands (its scroll-margin-top, under the sticky top bar).
 * Call it after the Challenge is mounted, because #challenge is the strip's last target.
 */
export function trackExhibitStrip(): void {
  const links = Array.from(document.querySelectorAll<HTMLAnchorElement>('.exhibit-strip-item'));
  const targets = links.map((link) => document.getElementById(link.hash.slice(1)));
  let frame = 0;
  const update = (): void => {
    frame = 0;
    let current = -1;
    targets.forEach((target, index) => {
      if (!target) return;
      const line = Number.parseFloat(getComputedStyle(target).scrollMarginTop) + 8;
      if (target.getBoundingClientRect().top <= line) current = index;
    });
    links.forEach((link, index) => {
      if (index === current) link.setAttribute('aria-current', 'true');
      else link.removeAttribute('aria-current');
    });
  };
  const schedule = (): void => {
    if (!frame) frame = requestAnimationFrame(update);
  };
  window.addEventListener('scroll', schedule, { passive: true });
  window.addEventListener('resize', schedule, { passive: true });
  update();
}
