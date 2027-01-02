/** The UI libraries with their own packages of TanStack Router and Start. The packages have the same functions. */
export const UI_LIBRARIES = ["react", "solid", "vue"];
const UI_ROUTER_PACKAGES = UI_LIBRARIES.map((library) => `@tanstack/${library}-router`);
const UI_START_PACKAGES = UI_LIBRARIES.map((library) => `@tanstack/${library}-start`);

export const UI_PACKAGES: readonly string[] = [...UI_ROUTER_PACKAGES, ...UI_START_PACKAGES];
export const ROUTER_PACKAGES: readonly string[] = [...UI_ROUTER_PACKAGES, "@tanstack/router-core"];
/** `@tanstack/start` is the earlier name. */
export const START_PACKAGES: readonly string[] = [...UI_START_PACKAGES, "@tanstack/start"];
