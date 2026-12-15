import React, { useRef, useEffect } from "react";
export interface SplitterProps {
  label: string;
  orientation: "vertical" | "horizontal";
  value: number;
  min: number;
  max: number;
  defaultValue: number;
  onChange: (value: number) => void;
  reverse?: boolean;
  controls?: string;
}
/** Controlled UI sizing only: does not select, move, or mutate application records. */
export function Splitter({
  label,
  orientation,
  value,
  min,
  max,
  defaultValue,
  onChange,
  reverse = false,
  controls,
}: SplitterProps) {
  const drag = useRef<{ pointer: number; start: number; size: number } | null>(
    null,
  );
  const prior = useRef<{ select: string; cursor: string } | null>(null);
  const clamp = (n: number) => Math.round(Math.max(min, Math.min(max, n)));
  const restore = () => {
    if (prior.current) {
      document.body.style.userSelect = prior.current.select;
      document.body.style.cursor = prior.current.cursor;
      prior.current = null;
    }
    drag.current = null;
  };
  useEffect(() => restore, []);
  return (
    <div
      className={`splitter ${orientation}`}
      role="separator"
      aria-label={label}
      aria-orientation={orientation}
      aria-controls={controls}
      aria-valuemin={min}
      aria-valuemax={max}
      aria-valuenow={Math.round(value)}
      aria-valuetext={`${Math.round(value)} pixels`}
      tabIndex={0}
      title={`${label} · Drag or use arrow keys; double-click to reset`}
      onPointerDown={(e) => {
        if (e.button !== 0) return;
        e.preventDefault();
        e.stopPropagation();
        drag.current = {
          pointer: e.pointerId,
          start: orientation === "vertical" ? e.clientX : e.clientY,
          size: value,
        };
        prior.current = {
          select: document.body.style.userSelect,
          cursor: document.body.style.cursor,
        };
        document.body.style.userSelect = "none";
        document.body.style.cursor =
          orientation === "vertical" ? "col-resize" : "row-resize";
        e.currentTarget.setPointerCapture?.(e.pointerId);
      }}
      onPointerMove={(e) => {
        const d = drag.current;
        if (!d || e.pointerId !== d.pointer) return;
        e.preventDefault();
        onChange(
          clamp(
            d.size +
              ((orientation === "vertical" ? e.clientX : e.clientY) - d.start) *
                (reverse ? -1 : 1),
          ),
        );
      }}
      onPointerUp={(e) => {
        if (drag.current?.pointer === e.pointerId) {
          restore();
          if (e.currentTarget.hasPointerCapture?.(e.pointerId))
            e.currentTarget.releasePointerCapture(e.pointerId);
        }
      }}
      onPointerCancel={restore}
      onLostPointerCapture={restore}
      onDoubleClick={() => onChange(clamp(defaultValue))}
      onKeyDown={(e) => {
        const smaller = orientation === "vertical" ? "ArrowLeft" : "ArrowUp",
          larger = orientation === "vertical" ? "ArrowRight" : "ArrowDown";
        if (![smaller, larger, "Home", "End", "Enter"].includes(e.key)) return;
        e.preventDefault();
        e.stopPropagation();
        onChange(
          e.key === "Home"
            ? min
            : e.key === "End"
              ? max
              : e.key === "Enter"
                ? clamp(defaultValue)
                : clamp(
                    value +
                      (e.key === larger ? 1 : -1) *
                        (reverse ? -1 : 1) *
                        (e.shiftKey ? 1 : 10),
                  ),
        );
      }}
    />
  );
}
