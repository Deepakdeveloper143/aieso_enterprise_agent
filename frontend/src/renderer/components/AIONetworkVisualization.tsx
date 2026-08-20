interface NetworkNode {
  id: string;
  label: string;
  icon: any;
  status: 'active' | 'warning' | 'error' | 'idle';
  position: { x: number; y: number };
}

interface NetworkEdge {
  from: string;
  to: string;
  active: boolean;
}

interface AIONetworkVisualizationProps {
  nodes: NetworkNode[];
  edges: NetworkEdge[];
  onNodeClick?: (nodeId: string) => void;
}

export function AIONetworkVisualization({ nodes, edges, onNodeClick }: AIONetworkVisualizationProps) {
  return (
    <div className="relative w-full h-full min-h-[400px] bg-slate-950 rounded-xl border border-slate-800 overflow-hidden">
      {/* Grid Background */}
      <div className="absolute inset-0 opacity-10">
        <div className="w-full h-full" style={{
          backgroundImage: `
            linear-gradient(rgba(59, 130, 246, 0.1) 1px, transparent 1px),
            linear-gradient(90deg, rgba(59, 130, 246, 0.1) 1px, transparent 1px)
          `,
          backgroundSize: '40px 40px'
        }} />
      </div>

      {/* SVG Connections */}
      <svg className="absolute inset-0 w-full h-full pointer-events-none">
        {edges.map((edge, index) => {
          const fromNode = nodes.find(n => n.id === edge.from);
          const toNode = nodes.find(n => n.id === edge.to);
          if (!fromNode || !toNode) return null;

          return (
            <g key={index}>
              <line
                x1={fromNode.position.x}
                y1={fromNode.position.y}
                x2={toNode.position.x}
                y2={toNode.position.y}
                stroke={edge.active ? '#3b82f6' : '#374151'}
                strokeWidth={edge.active ? 2 : 1}
                strokeDasharray={edge.active ? 'none' : '5,5'}
                className={edge.active ? 'ai-pulse' : ''}
              />
              {edge.active && (
                <circle
                  r={4}
                  fill="#3b82f6"
                >
                  <animate
                    attributeName="cx"
                    from={fromNode.position.x}
                    to={toNode.position.x}
                    dur="2s"
                    repeatCount="indefinite"
                  />
                  <animate
                    attributeName="cy"
                    from={fromNode.position.y}
                    to={toNode.position.y}
                    dur="2s"
                    repeatCount="indefinite"
                  />
                  <animate
                    attributeName="opacity"
                    values="0;1;0"
                    dur="2s"
                    repeatCount="indefinite"
                  />
                </circle>
              )}
            </g>
          );
        })}
      </svg>

      {/* Nodes */}
      {nodes.map((node) => {
        const NodeIcon = node.icon;
        return (
          <div
            key={node.id}
            onClick={() => onNodeClick?.(node.id)}
            className={`absolute transform -translate-x-1/2 -translate-y-1/2 cursor-pointer transition-all duration-300 hover:scale-110 ${
              node.status === 'active' ? 'active' :
              node.status === 'warning' ? 'warning' :
              node.status === 'error' ? 'critical' : ''
            }`}
            style={{
              left: `${node.position.x}%`,
              top: `${node.position.y}%`
            }}
          >
            <div className="network-node">
              <NodeIcon className="w-6 h-6" />
            </div>
            <div className="absolute -bottom-8 left-1/2 transform -translate-x-1/2 whitespace-nowrap">
              <span className="text-xs font-medium text-slate-300 bg-slate-900 px-2 py-1 rounded border border-slate-700">
                {node.label}
              </span>
            </div>
            <div className="absolute -top-2 -right-2">
              {node.status === 'active' && (
                <div className="w-3 h-3 bg-emerald-500 rounded-full animate-ping" />
              )}
              {node.status === 'warning' && (
                <div className="w-3 h-3 bg-amber-500 rounded-full" />
              )}
              {node.status === 'error' && (
                <div className="w-3 h-3 bg-red-500 rounded-full animate-pulse" />
              )}
            </div>
          </div>
        );
      })}

      {/* Legend */}
      <div className="absolute bottom-4 left-4 bg-slate-900/90 backdrop-blur-sm rounded-lg p-3 border border-slate-700">
        <div className="text-xs text-slate-400 mb-2 font-medium">STATUS</div>
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <div className="w-2 h-2 bg-emerald-500 rounded-full" />
            <span className="text-xs text-slate-300">Active</span>
          </div>
          <div className="flex items-center gap-2">
            <div className="w-2 h-2 bg-amber-500 rounded-full" />
            <span className="text-xs text-slate-300">Warning</span>
          </div>
          <div className="flex items-center gap-2">
            <div className="w-2 h-2 bg-red-500 rounded-full" />
            <span className="text-xs text-slate-300">Critical</span>
          </div>
        </div>
      </div>
    </div>
  );
}