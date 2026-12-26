import { createFileRoute } from "@tanstack/react-router";

export function PublicPage() {
  return null;
}

export const Route = createFileRoute("/_authenticated_/public")({ component: PublicPage });
