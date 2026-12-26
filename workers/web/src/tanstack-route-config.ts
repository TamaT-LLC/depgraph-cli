import path from "node:path";

/** The settings of TanStack that say where the routes are. */
export type PlaceSetting = "srcDirectory" | "routesDirectory" | "generatedRouteTree";

/** What one config file says about the places. A value is null when only running the config can tell it. */
export interface PlaceConfig {
  relativeFile: string;
  /** Whether the config sets up the plugin of Start, which replaces the places of `tsr.config.json` with its own. */
  isStart: boolean;
  /** Whether `routesDirectory` starts from `srcDirectory`, as in the Vite plugin of Start, or from the package. */
  isBelowSource: boolean;
  settings: ReadonlyMap<PlaceSetting, string | null>;
}

export interface AppliedSetting {
  name: PlaceSetting;
  value: string | null;
  relativeFile: string;
}

export interface TanStackPlaces {
  applied: AppliedSetting[];
  /** Relative to the package. Null when no config states it. */
  routesDirectory: string | null;
  generatedRouteTree: string | null;
}

/** The defaults of `tanstackStart()`. */
const START_SOURCE_DIRECTORY = "src";
const START_ROUTES_DIRECTORY = "routes";

/** Reads the settings of a config module. `settingOf` gives undefined for a setting that the module does not state. */
export function readPlaceConfig(
  relativeFile: string,
  source: string,
  settingOf: (name: PlaceSetting) => string | null | undefined,
): PlaceConfig {
  const isStart = /\btanstackStart\b/u.test(source);
  const names: PlaceSetting[] = [...(isStart ? ["srcDirectory" as const] : []), "routesDirectory", "generatedRouteTree"];
  const settings = names.map((name) => [name, settingOf(name)] as const).filter((entry): entry is [PlaceSetting, string | null] => entry[1] !== undefined);
  // The first releases had these settings in `tsr`, and only their defaults were below `srcDirectory`.
  return { relativeFile, isStart, isBelowSource: isStart && !/\btsr\s*:/u.test(source), settings: new Map(settings) };
}

/** Joins what the configs of a package state. A later config replaces the settings of an earlier one. */
export function tanStackPlaces(configs: readonly PlaceConfig[]): TanStackPlaces {
  const stated = new Map(configs.flatMap((config) => [...config.settings].map(([name, value]) => [name, { config, value }] as const)));
  const sourceDirectory = stated.has("srcDirectory") ? stated.get("srcDirectory")!.value : START_SOURCE_DIRECTORY;
  const placeOf = (name: PlaceSetting): string | null => {
    const { config, value } = stated.get(name) ?? {};
    if (!config || value === null || value === undefined) return null;
    if (!config.isBelowSource) return value;
    return sourceDirectory === null || path.isAbsolute(value) ? null : path.join(sourceDirectory, value);
  };
  const defaultRoutes = stated.has("srcDirectory") && sourceDirectory !== null ? path.join(sourceDirectory, START_ROUTES_DIRECTORY) : null;
  return {
    applied: [...stated].map(([name, { config, value }]) => ({ name, value, relativeFile: config.relativeFile })),
    routesDirectory: stated.has("routesDirectory") ? placeOf("routesDirectory") : defaultRoutes,
    generatedRouteTree: placeOf("generatedRouteTree"),
  };
}
