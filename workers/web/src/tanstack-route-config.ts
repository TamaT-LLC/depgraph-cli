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

/** A place that the configs of a package decide, with the setting that states it. */
export interface StatedPlace {
  name: PlaceSetting;
  value: string;
  relativeFile: string;
  /** The path from the package, or an absolute one. */
  target: string;
}

export interface TanStackPlaces {
  routes: StatedPlace | null;
  generatedTree: StatedPlace | null;
  /** The settings that only running their config can tell. */
  unread: Array<{ name: PlaceSetting; relativeFile: string }>;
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

const below = (directory: string, value: string): string => (path.isAbsolute(value) ? value : path.join(directory, value));

/** Joins what the configs of a package state. A later config replaces the settings of an earlier one. */
export function tanStackPlaces(configs: readonly PlaceConfig[]): TanStackPlaces {
  const stated = new Map(configs.flatMap((config) => [...config.settings].map(([name, value]) => [name, { config, value }] as const)));
  const source = stated.get("srcDirectory");
  const sourceDirectory = source ? source.value : START_SOURCE_DIRECTORY;
  const literals = new Map([...stated].flatMap(([name, { config: { relativeFile }, value }]) => (
    value === null ? [] : [[name, { value, relativeFile }] as const]
  )));
  const placeOf = (name: PlaceSetting, directory: string | null, child = "."): StatedPlace | null => {
    const setting = literals.get(name);
    if (!setting || directory === null) return null;
    return { name, value: setting.value, relativeFile: setting.relativeFile, target: path.join(below(directory, setting.value), child) };
  };
  const placeOfPlugin = (name: PlaceSetting): StatedPlace | null => placeOf(name, stated.get(name)?.config.isBelowSource ? sourceDirectory : ".");
  return {
    routes: stated.has("routesDirectory") ? placeOfPlugin("routesDirectory") : placeOf("srcDirectory", ".", START_ROUTES_DIRECTORY),
    generatedTree: placeOfPlugin("generatedRouteTree"),
    unread: [...stated].filter(([, { value }]) => value === null).map(([name, { config }]) => ({ name, relativeFile: config.relativeFile })),
  };
}
