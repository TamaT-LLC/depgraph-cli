"use server";

export default function ping(): Response {
  return new Response("pong");
}
