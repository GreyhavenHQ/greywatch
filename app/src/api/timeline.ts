// Session timeline and Home: the shapes are the generated
// types.ts (internal/local/api/tsgen.go); this file keeps the names the views use.

import type { TimelineItem } from "./types";

export type {
  Home,
  HomeFlag,
  HomeHealth,
  HomeTotals,
  NewDestination,
  TimelineCall,
  TimelineFold,
  TimelineItem,
  TimelineOverview,
  OverviewLanes,
  TimelinePage,
  TimelineStep,
  TimelineTool,
} from "./types";

export type TimelineItemKind = TimelineItem["kind"];
