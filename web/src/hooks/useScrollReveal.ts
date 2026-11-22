import { useEffect, useRef, type RefObject } from "react";

export function useScrollReveal(options: {
  rootMargin?: string;
  threshold?: number;
  once?: boolean;
} = {}) {
  const { rootMargin = "0px 0px -50px 0px", threshold = 0.1, once = false } = options;
  const elementRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const element = elementRef.current;
    if (!element) return;

    const prefersReducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (prefersReducedMotion) {
      element.classList.add("visible");
      return;
    }

    // Safety timeout fallback - ensure visible after 2s max
    const safetyTimer = window.setTimeout(() => {
      console.log("[useScrollReveal] Safety timeout - forcing visible");
      element.classList.add("visible");
    }, 2000);

    // Check if element is already in viewport (accounting for rootMargin)
    const checkInView = () => {
      const rect = element.getBoundingClientRect();
      const marginBottom = parseInt(rootMargin.split(" ")[2]) || 0;
      const viewportHeight = window.innerHeight;
      return rect.top < viewportHeight + marginBottom && rect.bottom > 0;
    };

    // If already in view, mark visible immediately
    if (checkInView()) {
      console.log("[useScrollReveal] Already in view, adding visible");
      element.classList.add("visible");
      window.clearTimeout(safetyTimer);
      // Don't return - still need observer for re-animation on scroll away/back
    }

    const observer = new IntersectionObserver(
      ([entry]) => {
        console.log("[useScrollReveal] Intersection:", entry.isIntersecting, entry.target);
        if (entry.isIntersecting) {
          entry.target.classList.add("visible");
          if (once) observer.unobserve(entry.target);
        } else if (!once) {
          // Remove visible class when leaving viewport so it can re-animate on re-entry
          entry.target.classList.remove("visible");
        }
      },
      { threshold, rootMargin }
    );

    observer.observe(element);
    return () => {
      observer.disconnect();
      window.clearTimeout(safetyTimer);
    };
  }, [threshold, rootMargin, once]);

  return { ref: elementRef as RefObject<HTMLDivElement> };
}