import path from "node:path";
import type { PluginSettings } from "./tanstack-plugin-settings";

/** The settings of TanStack that say where the routes are. */
export type PlaceSetting = "srcDirectory" | "routesDirectory" | "generatedRouteTree";

/** What one config file says about the places. A value is null when only running the config can tell it. */
export interface PlaceConfig {
  relativeFile: string;
  isCalled: boolean;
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

export function readPlaceConfig(relativeFile: string, { isCalled, isStart, stringOf, has }: Pick<PluginSettings, "isCalled" | "isStart" | "stringOf" | "has">): PlaceConfig {
  const names: PlaceSetting[] = [...(isStart ? ["srcDirectory" as const] : []), "routesDirectory", "generatedRouteTree"];
  const settings = names.flatMap((name) => {
    const value = stringOf(name);
    return value === undefined ? [] : [[name, value] as const];
  });
  // The first releases had these settings in `tsr`, and only their defaults were below `srcDirectory`.
  return { relativeFile, isCalled, isStart, isBelowSource: isStart && !has("tsr"), settings: new Map(settings) };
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
