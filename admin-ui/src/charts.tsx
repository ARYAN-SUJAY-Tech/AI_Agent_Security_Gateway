// Charts as plain SVG and HTML: no chart library, and no inline styles in the
// markup. Green, red and yellow only ever mean allowed, blocked and held for
// review, and every chart also has its numbers as a table.

import { useEffect, useRef, useState, type KeyboardEvent } from "react";
import { Link } from "react-router-dom";

import { RESULTS, bucketLabel, ticks, total } from "./report";
import type { Counts, SummaryBucket } from "./types";

const HEIGHT = 250;
const TOP = 12;
const BOTTOM = 26;
const GAP = 2;

export function Legend() {
  return (
    <ul className="legend">
      {RESULTS.map(({ key, label }) => (
        <li key={key}>
          <i className={`swatch ${key}`} />
          {label}
        </li>
      ))}
    </ul>
  );
}

/** A column with a rounded top end and a square base. */
function column(x: number, y: number, width: number, height: number, rounded: boolean): string {
  const r = rounded ? Math.min(3, width / 2, height) : 0;
  return `M${x} ${y + height}V${y + r}q0 ${-r} ${r} ${-r}h${width - 2 * r}q${r} 0 ${r} ${r}V${y + height}z`;
}

export function DecisionsChart({ series, unit }: { series: SummaryBucket[]; unit: "hour" | "day" }) {
  const box = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(900);
  const [active, setActive] = useState<number | null>(null);
  useEffect(() => {
    if (!box.current) return;
    const observer = new ResizeObserver(([entry]) => {
      // While printing, keep the drawing and let it scale to the paper.
      if (entry && entry.contentRect.width > 0 && !window.matchMedia("print").matches) {
        setWidth(Math.round(entry.contentRect.width));
      }
    });
    observer.observe(box.current);
    return () => observer.disconnect();
  }, []);

  const steps = ticks(Math.max(...series.map(total), 0));
  const top = steps.at(-1) ?? 1;
  const left = 14 + Math.max(...steps.map((step) => step.toLocaleString("en").length)) * 7.5;
  const plot = HEIGHT - TOP - BOTTOM;
  const band = (width - left) / series.length;
  const bar = Math.max(2, Math.min(24, band * 0.68));
  const y = (value: number) => TOP + plot - (value / top) * plot;
  const every = Math.ceil(series.length / Math.max(2, Math.floor((width - left) / 64)));
  const current = active === null ? undefined : series[active];

  function move(event: KeyboardEvent) {
    const last = series.length - 1;
    if (event.key === "ArrowRight") setActive(active === null ? 0 : Math.min(last, active + 1));
    else if (event.key === "ArrowLeft") setActive(active === null ? last : Math.max(0, active - 1));
    else if (event.key === "Escape") setActive(null);
    else return;
    event.preventDefault();
  }

  return (
    <div className="chart" ref={box} onMouseLeave={() => setActive(null)}>
      <svg
        viewBox={`0 0 ${width} ${HEIGHT}`}
        role="img"
        aria-label={`Requests per ${unit}: allowed, blocked and held for review. Use the arrow keys to read each ${unit}.`}
        tabIndex={0}
        onKeyDown={move}
        onBlur={() => setActive(null)}
      >
        {steps.map((step) => (
          <g key={step}>
            <path className={step === 0 ? "axis" : "grid"} d={`M${left} ${Math.round(y(step)) + 0.5}H${width}`} />
            <text x={left - 8} y={y(step) + 4} textAnchor="end">
              {step.toLocaleString("en")}
            </text>
          </g>
        ))}
        {series.map((item, index) => {
          const x = left + band * index + (band - bar) / 2;
          const parts = RESULTS.filter(({ key }) => item[key] > 0);
          let base = TOP + plot;
          return (
            <g key={item.start} onMouseEnter={() => setActive(index)}>
              <rect className={index === active ? "hit active" : "hit"} x={left + band * index} y={TOP} width={band} height={plot} />
              {parts.map(({ key }, position) => {
                // A single refusal must stay visible next to thousands of allowed calls.
                const height = Math.max(2, (item[key] / top) * plot - (position > 0 ? GAP : 0));
                base -= height + (position > 0 ? GAP : 0);
                return <path key={key} className={key} d={column(x, base, bar, height, position === parts.length - 1)} />;
              })}
              {index % every === 0 && (
                <text x={left + band * (index + 0.5)} y={HEIGHT - 6} textAnchor="middle">
                  {bucketLabel(item.start, unit)}
                </text>
              )}
            </g>
          );
        })}
      </svg>
      {current && active !== null && (
        <div
          className="tooltip"
          role="status"
          style={{ left: Math.min(Math.max(left + band * (active + 0.5), 100), Math.max(100, width - 100)) }}
        >
          <b>{bucketLabel(current.start, unit, true)}</b>
          {RESULTS.map(({ key, label }) => (
            <span key={key}>
              <i className={`swatch ${key}`} />
              {label} <strong>{current[key].toLocaleString("en")}</strong>
            </span>
          ))}
        </div>
      )}
    </div>
  );
}

export interface RankedRow extends Counts {
  key: string;
  name: string;
  to?: string | undefined;
}

/** A table whose second column draws each row to a common scale. */
export function RankedTable({ heading, rows }: { heading: string; rows: RankedRow[] }) {
  const most = Math.max(...rows.map(total), 1);
  return (
    <table className="ranked">
      <thead>
        <tr>
          <th scope="col">{heading}</th>
          <th scope="col" className="bars">
            <span className="visually-hidden">Share of requests</span>
          </th>
          {RESULTS.map(({ key, label }) => (
            <th scope="col" className="number" key={key}>
              {label}
            </th>
          ))}
        </tr>
      </thead>
      <tbody>
        {rows.map((row) => (
          <tr key={row.key}>
            <td>{row.to ? <Link to={row.to}>{row.name}</Link> : row.name}</td>
            <td className="bars" aria-hidden="true">
              <div className="track">
                {RESULTS.filter(({ key }) => row[key] > 0).map(({ key }) => (
                  <i key={key} className={key} style={{ width: `${(100 * row[key]) / most}%` }} />
                ))}
              </div>
            </td>
            {RESULTS.map(({ key }) => (
              <td className="number" key={key}>
                {row[key].toLocaleString("en")}
              </td>
            ))}
          </tr>
        ))}
      </tbody>
    </table>
  );
}
