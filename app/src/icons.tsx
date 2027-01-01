// Small line icons (16 px, stroke = currentColor).

import type { ReactNode } from "react";

function Svg({ children, size = 16 }: { children: ReactNode; size?: number }) {
  return (
    <svg
      className="icon"
      width={size}
      height={size}
      viewBox="0 0 16 16"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.4"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      {children}
    </svg>
  );
}

export const Icon = {
  home: () => (
    <Svg>
      <path d="M2 7.2 8 2.5l6 4.7M3.5 6.2v7.3h3.2V10h2.6v3.5h3.2V6.2" />
    </Svg>
  ),
  // Timeline item kinds (13 px).
  command: () => (
    <Svg size={13}>
      <rect x="1.5" y="2.5" width="13" height="11" rx="2" />
      <path d="M4.5 6.5 6.5 8l-2 1.5M8.5 10h3" />
    </Svg>
  ),
  exit: () => (
    <Svg size={13}>
      <circle cx="8" cy="8" r="6" />
      <rect x="5.8" y="5.8" width="4.4" height="4.4" rx="0.6" />
    </Svg>
  ),
  file: () => (
    <Svg size={13}>
      <path d="M4 1.5h5l3.5 3.5v9.5H4z" />
      <path d="M9 1.5V5h3.5" />
    </Svg>
  ),
  key: () => (
    <Svg size={13}>
      <circle cx="5.5" cy="10.5" r="3" />
      <path d="m7.7 8.3 6-6M11.5 4.5l1.5 1.5M10 6l1.2 1.2" />
    </Svg>
  ),
  connect: () => (
    <Svg size={13}>
      <circle cx="8" cy="8" r="6.5" />
      <path d="M1.5 8h13M8 1.5c-2 2-2.8 4-2.8 6.5S6 12.5 8 14.5M8 1.5c2 2 2.8 4 2.8 6.5S10 12.5 8 14.5" />
    </Svg>
  ),
  flag: () => (
    <Svg size={13}>
      <path d="M3.5 14.5v-12M3.5 2.5h8.5l-2 3 2 3H3.5" />
    </Svg>
  ),
  fold: () => (
    <Svg size={13}>
      <path d="M2.5 4.5h11M2.5 8h11M2.5 11.5h7" />
    </Svg>
  ),
  check: () => (
    <Svg size={14}>
      <circle cx="8" cy="8" r="6.5" />
      <path d="m5.2 8.2 1.9 1.9 3.8-4" />
    </Svg>
  ),
  activity: () => (
    <Svg>
      <path d="M1.5 8h3l2-5 3 10 2-5h3" />
    </Svg>
  ),
  processes: () => (
    <Svg>
      <rect x="1.5" y="2.5" width="13" height="11" rx="2" />
      <path d="M4.5 6.5 6.5 8l-2 1.5M8.5 10h3" />
    </Svg>
  ),
  destinations: () => (
    <Svg>
      <circle cx="8" cy="8" r="6.5" />
      <path d="M1.5 8h13M8 1.5c-2 2-2.8 4-2.8 6.5S6 12.5 8 14.5M8 1.5c2 2 2.8 4 2.8 6.5S10 12.5 8 14.5" />
    </Svg>
  ),
  files: () => (
    <Svg>
      <path d="M4 1.5h5l3.5 3.5v9.5H4z" />
      <path d="M9 1.5V5h3.5M6.5 9h4M6.5 11.5h4" />
    </Svg>
  ),
  rules: () => (
    <Svg>
      <path d="M8 1.5 13.5 3.5v4c0 3.3-2.3 5.8-5.5 7-3.2-1.2-5.5-3.7-5.5-7v-4z" />
      <path d="m5.6 8 1.7 1.7 3.2-3.4" />
    </Svg>
  ),
  sessions: () => (
    <Svg>
      <path d="M2.5 3.5h11v7h-6l-3 2.5v-2.5h-2z" />
    </Svg>
  ),
  ask: () => (
    <Svg>
      <path d="M8 1.5l1.5 4 4 1.5-4 1.5L8 12.5 6.5 8.5l-4-1.5 4-1.5zM13 11.5l.6 1.4 1.4.6-1.4.6-.6 1.4-.6-1.4-1.4-.6 1.4-.6z" />
    </Svg>
  ),
  setup: () => (
    <Svg>
      <path d="M10.5 1.8a3.5 3.5 0 0 0-3.9 4.7L1.9 11.2a1.4 1.4 0 0 0 2 2l4.7-4.7a3.5 3.5 0 0 0 4.7-3.9l-2 2-1.9-.4-.4-1.9z" />
    </Svg>
  ),
  docs: () => (
    <Svg>
      <path d="M2 3c2-.8 4-.8 6 .5v10c-2-1.3-4-1.3-6-.5zM14 3c-2-.8-4-.8-6 .5v10c2-1.3 4-1.3 6-.5z" />
    </Svg>
  ),
  settings: () => (
    <Svg>
      <circle cx="8" cy="8" r="2.2" />
      <path d="M8 1.5v1.8M8 12.7v1.8M14.5 8h-1.8M3.3 8H1.5M12.6 3.4l-1.3 1.3M4.7 11.3l-1.3 1.3M12.6 12.6l-1.3-1.3M4.7 4.7 3.4 3.4" />
    </Svg>
  ),
  sidebar: () => (
    <Svg>
      <rect x="1.5" y="2.5" width="13" height="11" rx="2" />
      <path d="M6 2.5v11" />
    </Svg>
  ),
  search: () => (
    <Svg size={14}>
      <circle cx="7" cy="7" r="4.5" />
      <path d="m10.5 10.5 3.5 3.5" />
    </Svg>
  ),
  close: () => (
    <Svg>
      <path d="m4 4 8 8M12 4l-8 8" />
    </Svg>
  ),
  shield: () => (
    <Svg size={22}>
      <path d="M8 1.5 2.5 3.6v4.1c0 3.2 2.2 5.6 5.5 6.8 3.3-1.2 5.5-3.6 5.5-6.8V3.6L8 1.5z" />
      <path d="M8 5.2v3.4M8 10.8v.1" />
    </Svg>
  ),
  lock: () => (
    <Svg size={13}>
      <rect x="3" y="7" width="10" height="7" rx="1.5" />
      <path d="M5 7V5a3 3 0 0 1 6 0v2" />
    </Svg>
  ),
  unlock: () => (
    <Svg size={13}>
      <rect x="3" y="7" width="10" height="7" rx="1.5" />
      <path d="M5 7V5a3 3 0 0 1 5.8-1" />
    </Svg>
  ),
};
