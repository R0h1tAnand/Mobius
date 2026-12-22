"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

const LINKS = [
  { href: "/", label: "Scans", match: (path: string) => path === "/" || path.startsWith("/scans") },
  { href: "/advisories", label: "Advisories", match: (p: string) => p.startsWith("/advisories") },
];

export function NavLinks({ path }: { path: string }) {
  return (
    <nav aria-label="Main" className="segmented">
      {LINKS.map((link) => (
        <Link key={link.href} href={link.href} aria-current={link.match(path) ? "true" : undefined}>
          {link.label}
        </Link>
      ))}
    </nav>
  );
}

export function Nav() {
  return <NavLinks path={usePathname()} />;
}
