"use client";

import "@xyflow/react/dist/base.css";

import dagre from "@dagrejs/dagre";
import {
  Background,
  Controls,
  Handle,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
  type ReactFlowInstance,
} from "@xyflow/react";
import { useEffect, useMemo, useState, useSyncExternalStore } from "react";

import { Command } from "@/components/command";
import type { Reach, ReachNode, ReachPath } from "@/lib/api";

// More paths than this stop being readable as a picture; the list still has them all.
const DRAWN = 30;
const FROM = {
  app: "Another app reaches",
  webview: "Web content calls",
  react: "JavaScript calls",
  flutter: "Dart calls",
};

function reachedBy(path: ReachPath) {
  return who(path) + (path.fixed ? ", fixed argument" : "");
}

function who(path: ReachPath) {
  if (path.source && path.source !== "app") return `, ${path.source} bridge`;
  const who = path.open ? ", open to any app" : ", guarded";
  return who + (path.needs_tap ? ", needs a tap" : ", no tap needed");
}

const WIDTH = 188;
const HEIGHT = 54;
const KINDS = { component: "Component", java: "Java", native: "Native", sink: "Dangerous call" };
const VIA = {
  entry: "entry point",
  call: "calls",
  callback: "callback",
  tap: "waits for a tap",
  launch: "launches",
  jni: "JNI",
};

type Data = { node: ReachNode; entry: boolean; vertical: boolean; state: "on" | "off" };
type Card = Node<Data, "card">;

function CardNode({ data }: NodeProps<Card>) {
  const { node, entry, vertical, state } = data;
  return (
    <div className="graph-node" data-kind={node.kind} data-state={state} title={node.context}>
      <Handle type="target" position={vertical ? Position.Top : Position.Left} />
      <span className="graph-kind">{entry ? (node.kind === "component" ? "Exported" : "Bridge") : KINDS[node.kind]}</span>
      <span className="mono truncate">{node.label}</span>
      <Handle type="source" position={vertical ? Position.Bottom : Position.Right} />
    </div>
  );
}
const nodeTypes = { card: CardNode };

const NARROW = "(max-width: 40rem)";
function subscribe(change: () => void) {
  const query = window.matchMedia(NARROW);
  query.addEventListener("change", change);
  return () => query.removeEventListener("change", change);
}

function draw(reach: Reach, paths: ReachPath[], selected: ReachPath, vertical: boolean) {
  const byId = new Map(reach.nodes.map((n) => [n.id, n]));
  // The engine keeps one sink per call site; the picture shows each dangerous call once.
  const key = (id: string) => {
    const node = byId.get(id)!;
    return node.kind === "sink" ? `sink:${node.label}` : id;
  };
  const chosen = new Set(selected.steps.map((s) => key(s.node)));
  const chosenEdges = new Set(
    selected.steps.slice(1).map((s, i) => `${key(selected.steps[i].node)}>${key(s.node)}`),
  );

  const entries = new Set(paths.map((p) => p.steps[0].node));
  const nodes = new Map<string, ReachNode>();
  const edges = new Map<string, Edge>();
  for (const path of paths) {
    path.steps.forEach((step, i) => {
      nodes.set(key(step.node), byId.get(step.node)!);
      if (i === 0) return;
      const source = key(path.steps[i - 1].node);
      const target = key(step.node);
      const id = `${source}>${target}`;
      const on = chosenEdges.has(id);
      edges.set(id, {
        id,
        source,
        target,
        type: "smoothstep",
        animated: on,
        // The long wording does not fit between two cards.
        label:
          step.via === "call" || step.via === "entry"
            ? undefined
            : step.via === "tap"
              ? "tap"
              : VIA[step.via],
        className: on ? "graph-on" : "graph-off",
        zIndex: on ? 1 : 0,
      });
    });
  }

  const layout = new dagre.graphlib.Graph().setDefaultEdgeLabel(() => ({}));
  layout.setGraph({ rankdir: vertical ? "TB" : "LR", nodesep: 24, ranksep: 48 });
  for (const id of nodes.keys()) layout.setNode(id, { width: WIDTH, height: HEIGHT });
  for (const edge of edges.values()) layout.setEdge(edge.source, edge.target);
  dagre.layout(layout);

  const cards: Card[] = [...nodes].map(([id, node]) => {
    const { x, y } = layout.node(id);
    return {
      id,
      type: "card",
      position: { x: x - WIDTH / 2, y: y - HEIGHT / 2 },
      data: { node, entry: entries.has(id), vertical, state: chosen.has(id) ? "on" : "off" },
      width: WIDTH,
      height: HEIGHT,
    };
  });
  return { nodes: cards, edges: [...edges.values()], chosen };
}

export function ReachGraph({ reach }: { reach: Reach }) {
  const [index, setIndex] = useState(0);
  const [flow, setFlow] = useState<ReactFlowInstance<Card> | null>(null);
  const vertical = useSyncExternalStore(
    subscribe,
    () => window.matchMedia(NARROW).matches,
    () => false,
  );
  const selected = reach.paths[index];
  const { nodes, edges, chosen } = useMemo(() => {
    // A phone has room for one chain, read top to bottom.
    const paths = vertical ? [selected] : reach.paths.slice(0, DRAWN);
    if (!paths.includes(selected)) paths.push(selected);
    return draw(reach, paths, selected, vertical);
  }, [reach, selected, vertical]);

  // Bring the chosen path into view. Zoom stops short of making labels unreadable.
  useEffect(() => {
    const still = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    void flow?.fitView({
      nodes: [...chosen].map((id) => ({ id })),
      duration: still ? 0 : 500,
      padding: 0.05,
      minZoom: 0.45,
      maxZoom: 1,
    });
  }, [flow, chosen]);

  const labels = new Map(reach.nodes.map((n) => [n.id, n]));

  return (
    <>
      <ul className="path-list" aria-label="Paths to dangerous calls">
        {reach.paths.map((path, i) => (
          <li key={`${path.source}:${path.component}:${path.steps.at(-1)!.node}`}>
            <button type="button" aria-pressed={i === index} onClick={() => setIndex(i)}>
              <span className={path.severity === "high" && !path.fixed ? "miss" : "text-muted"}>
                {path.fixed ? "Fixed" : path.severity === "high" ? "High" : "Medium"}
              </span>
              <span className="min-w-0">
                <span className="mono block truncate font-medium">
                  {labels.get(path.steps.at(-1)!.node)!.label}
                </span>
                <span className="text-muted block truncate">
                  {path.category}, from {path.component.split(".").pop()}
                  {reachedBy(path)}
                </span>
              </span>
              <span className="text-muted whitespace-nowrap">{path.steps.length - 1} steps</span>
            </button>
          </li>
        ))}
      </ul>

      <div className="graph" aria-hidden="true">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          nodeTypes={nodeTypes}
          onInit={setFlow}
          nodesDraggable={false}
          nodesConnectable={false}
          nodesFocusable={false}
          edgesFocusable={false}
          preventScrolling={false}
          minZoom={0.2}
          onNodeClick={(_, node) => {
            const found = reach.paths.findIndex((p) =>
              p.steps.some(
                (s) =>
                  s.node === node.id || `sink:${labels.get(s.node)!.label}` === node.id,
              ),
            );
            if (found >= 0 && !chosen.has(node.id)) setIndex(found);
          }}
        >
          <Background gap={16} />
          <Controls showInteractive={false} />
        </ReactFlow>
      </div>
      {reach.paths.length > DRAWN && (
        <p className="text-muted text-[0.8125rem]">
          The graph draws the first {DRAWN} paths and the one you pick.
        </p>
      )}

      <h2 className="group-title">Selected path</h2>
      <ol key={index} className="steps">
        {selected.steps.map((step, i) => {
          const node = labels.get(step.node)!;
          return (
            <li
              key={step.node}
              data-kind={node.kind}
              style={{ animationDelay: `${i * 45}ms` }}
            >
              <span className="text-muted text-[0.8125rem]">
                {i === 0 ? FROM[selected.source ?? "app"] : VIA[step.via]}
              </span>
              <span className="mono block font-medium">{node.label}</span>
              {node.context && <span className="text-muted mono block">{node.context}</span>}
            </li>
          );
        })}
      </ol>
      {selected.poc && selected.poc.length > 0 && (
        <>
          <h2 className="group-title">Try it on a test device</h2>
          {selected.poc.map((command) => (
            <Command key={command} text={command} />
          ))}
        </>
      )}
    </>
  );
}
