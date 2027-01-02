/** The UI libraries with their own packages of TanStack Router and Start. The packages have the same functions. */
const UI_LIBRARIES = ["react", "solid", "vue"];

export const ROUTER_PACKAGES: readonly string[] = [...UI_LIBRARIES.map((library) => `@tanstack/${library}-router`), "@tanstack/router-core"];
/** `@tanstack/start` is the earlier name. */
export const START_PACKAGES: readonly string[] = [...UI_LIBRARIES.map((library) => `@tanstack/${library}-start`), "@tanstack/start"];
