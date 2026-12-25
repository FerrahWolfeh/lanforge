import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
	return twMerge(clsx(inputs));
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type WithoutChild<T> = T extends { child?: any } ? Omit<T, "child"> : T;
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type WithoutChildren<T> = T extends { children?: any } ? Omit<T, "children"> : T;
export type WithoutChildrenOrChild<T> = WithoutChildren<WithoutChild<T>>;
export type WithElementRef<T, U extends HTMLElement = HTMLElement> = T & { ref?: U | null };

const numberFormat = new Intl.NumberFormat("en-US");

/** A count with the UI's own (English) digit grouping, whatever the browser's locale. */
export function formatNumber(value: number): string {
	return numberFormat.format(value);
}

export * from "./utils/format";
export * from "./utils/polling";
export * from "./utils/timers";
export * from "./utils/download";
