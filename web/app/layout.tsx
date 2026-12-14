import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Launch-Readiness Auditor",
  description: "Plain-English fix cards that close the route leaking your data.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body className="min-h-screen antialiased text-slate-900 bg-slate-50">
        {children}
      </body>
    </html>
  );
}
