// Flow chart size. The right margin leaves room for the last column's labels.
const flowMargin = { top: 30, right: 150, bottom: 10, left: 0 };
const flowWidth = 800 - flowMargin.left - flowMargin.right;
const flowHeight = 720 - flowMargin.top - flowMargin.bottom;

const topFlawTypes = 12; // flaw types beyond the 12 most common share one "Other flaw types" block
const topPatterns = 12;  // same for attack patterns
const labelLength = 30;
const nodeGray = '#666666';
const columnTitles = ['Flaw family', 'Flaw type (CWE)', 'Attack pattern (CAPEC)', 'Attack stage (ATT&CK)'];

// Where a block sits in its column: real groups first, then the "Other" groups, then the groups with no data
const groupOrder = { named: 0, other: 1, missing: 2 };

function shorten(text) {
    return text.length > labelLength ? text.slice(0, labelLength - 1) + '…' : text;
}

// The ids (CWE or CAPEC) that carry the most weight across all bugs
function mostCommon(bugs, idOf, limit) {
    const weight = new Map();
    bugs.forEach(bug => {
        bug.paths.forEach(path => {
            const id = idOf(path);
            if (id) weight.set(id, (weight.get(id) ?? 0) + 1 / bug.paths.length);
        });
    });
    return new Set(d3.sort(weight, ([, w]) => -w).slice(0, limit).map(([id]) => id));
}

// Build Sankey nodes and links. Each bug has a total weight of 1, split evenly across its paths, so the
// blocks in each column add up to the bugs that reach that column.
function buildFlowGraph(bugs) {
    const keptFlawTypes = mostCommon(bugs, p => p.cweId, topFlawTypes);
    const keptPatterns = mostCommon(bugs, p => p.capecId, topPatterns);
    const nodes = new Map();
    const links = new Map();

    function addNode(id, column, title, group = 'named') {
        if (!nodes.has(id)) nodes.set(id, { id, column, title, group, label: shorten(title) });
        return id;
    }

    function familyGroup(family) {
        if (family === 'Unknown') return 'missing';
        return family === 'Other' ? 'other' : 'named';
    }

    // One link per source, target and family, so every band keeps its family color.
    // pathKeys ("CVE-2024-1234#3") record which exact paths run along a band, for click-to-trace.
    function addLink(source, target, path, value) {
        const key = `${source}|${target}|${path.family}`;
        if (!links.has(key)) {
            links.set(key, { source, target, family: path.family, value: 0, bugs: new Set(), pathKeys: new Set() });
        }
        const link = links.get(key);
        link.value += value;
        link.bugs.add(path.bugId);
        link.pathKeys.add(path.key);
    }

    bugs.forEach(bug => {
        const share = 1 / bug.paths.length;
        bug.paths.forEach((bugPath, index) => {
            const path = { ...bugPath, bugId: bug.id, key: `${bug.id}#${index}` };
            const family = addNode(`family:${path.family}`, 0, path.family, familyGroup(path.family));

            if (!path.cweId) {
                addLink(family, addNode('flaw:none', 1, 'No flaw type listed', 'missing'), path, share);
                return;
            }
            const flaw = keptFlawTypes.has(path.cweId)
                ? addNode(`flaw:${path.cweId}`, 1, `${path.cweId} ${path.cweName}`.trim())
                : addNode('flaw:other', 1, 'Other flaw types', 'other');
            addLink(family, flaw, path, share);

            if (!path.capecId) {
                addLink(flaw, addNode('pattern:none', 2, 'No attack pattern on file', 'missing'), path, share);
                return;
            }
            const pattern = keptPatterns.has(path.capecId)
                ? addNode(`pattern:${path.capecId}`, 2, `${path.capecId} ${path.capecName}`)
                : addNode('pattern:other', 2, 'Other attack patterns', 'other');
            addLink(flaw, pattern, path, share);

            // A technique can belong to several stages, so the path's weight is split again
            if (path.tactics.length === 0) {
                addLink(pattern, addNode('stage:none', 3, 'Not mapped to ATT&CK', 'missing'), path, share);
                return;
            }
            path.tactics.forEach(stage => {
                addLink(pattern, addNode(`stage:${stage}`, 3, stage), path, share / path.tactics.length);
            });
        });
    });
    return { nodes: [...nodes.values()], links: [...links.values()] };
}

function collectFromLinks(node, field) {
    const items = new Set();
    [...node.sourceLinks, ...node.targetLinks].forEach(link => link[field].forEach(item => items.add(item)));
    return items;
}

// Sort blocks top to bottom: by group, then families in legend order, then everything else biggest first
function compareBlocks(a, b) {
    const byGroup = groupOrder[a.group] - groupOrder[b.group];
    if (byGroup !== 0) return byGroup;
    if (a.column === 0) {
        return families.findIndex(f => f.name === a.title) - families.findIndex(f => f.name === b.title);
    }
    return b.value - a.value;
}

function drawFlowChart(bugs) {
    const bugById = new Map(bugs.map(d => [d.id, d]));

    const sankey = d3.sankey()
        .nodeId(d => d.id)
        .nodeAlign(d3.sankeyLeft)
        .nodeWidth(12)
        .nodePadding(9)
        .nodeSort(compareBlocks)
        .extent([[0, 0], [flowWidth, flowHeight]]);
    const { nodes, links } = sankey(buildFlowGraph(bugs));

    const svg = d3.select('#flow-vis')
        .append('svg')
        .attr('viewBox', `0 0 ${flowWidth + flowMargin.left + flowMargin.right} ${flowHeight + flowMargin.top + flowMargin.bottom}`)
        .append('g')
        .attr('transform', `translate(${flowMargin.left},${flowMargin.top})`);

    const columnX = d3.rollup(nodes, v => v[0].x0, d => d.column);
    svg.selectAll('.column-title')
        .data(columnTitles)
        .join('text')
        .attr('class', 'column-title chart-label strong')
        .attr('x', (d, i) => columnX.get(i))
        .attr('y', -14)
        .text(d => d);

    const bands = svg.append('g')
        .attr('fill', 'none')
        .selectAll('path')
        .data(links)
        .join('path')
        .attr('d', d3.sankeyLinkHorizontal())
        .attr('stroke', d => familyColor(d.family))
        .attr('stroke-width', d => Math.max(1, d.width))
        .attr('stroke-opacity', 0.45)
        .on('mouseover', (event, d) => showTooltip(event, `${d.source.title} to ${d.target.title}`,
            [`${d.bugs.size} exploited ${d.bugs.size === 1 ? 'bug' : 'bugs'}, ${d.family}`]))
        .on('mousemove', moveTooltip)
        .on('mouseout', hideTooltip);

    const blocks = svg.append('g')
        .selectAll('g')
        .data(nodes)
        .join('g')
        .attr('class', 'flow-node')
        .attr('tabindex', 0)
        .attr('role', 'button')
        .attr('aria-label', d => `${d.title}, ${collectFromLinks(d, 'bugs').size} bugs`);

    blocks.append('rect')
        .attr('x', d => d.x0)
        .attr('y', d => d.y0)
        .attr('width', d => d.x1 - d.x0)
        .attr('height', d => Math.max(1, d.y1 - d.y0))
        .attr('fill', d => d.column === 0 ? familyColor(d.title) : nodeGray);

    blocks.append('text')
        .attr('class', 'chart-label flow-label')
        .attr('x', d => d.x1 + 6)
        .attr('y', d => (d.y0 + d.y1) / 2)
        .attr('dy', '0.35em')
        .text(d => d.label);

    let selected = null;

    function updateSelection() {
        d3.select('#flow-reset').property('hidden', selected === null);
        if (selected === null) {
            bands.attr('stroke-opacity', 0.45);
            blocks.attr('opacity', 1);
            d3.select('#flow-readout').text('Click a block or a colored band to light up its paths.');
            return;
        }

        // Highlight only the paths that run through the selected block or along the selected band
        const { bugIds, pathKeys, where } = tracedPaths(selected);
        const onPath = link => [...link.pathKeys].some(key => pathKeys.has(key));
        bands.attr('stroke-opacity', d => onPath(d) ? 0.85 : 0.05);
        blocks.attr('opacity', d => [...d.sourceLinks, ...d.targetLinks].some(onPath) ? 1 : 0.25);

        const stages = new Set();
        pathKeys.forEach(key => {
            const [bugId, index] = key.split('#');
            bugById.get(bugId).paths[+index].tactics.forEach(stage => stages.add(stage));
        });
        const reach = stages.size === 0
            ? 'MITRE maps none of these paths to an ATT&CK attack stage.'
            : `These paths reach ${stages.size} ATT&CK attack ${stages.size === 1 ? 'stage' : 'stages'}.`;
        d3.select('#flow-readout')
            .text(`${bugIds.size} exploited ${bugIds.size === 1 ? 'bug passes' : 'bugs pass'} ${where}. ${reach}`);
    }

    // A selection is either a block (a Sankey node) or a band (a Sankey link)
    function tracedPaths(item) {
        const isBlock = 'sourceLinks' in item;
        if (isBlock) {
            return {
                bugIds: collectFromLinks(item, 'bugs'),
                pathKeys: collectFromLinks(item, 'pathKeys'),
                where: `through ${item.title}`,
            };
        }
        return {
            bugIds: item.bugs,
            pathKeys: item.pathKeys,
            where: `from ${item.source.title} to ${item.target.title} (${item.family})`,
        };
    }

    function toggle(item) {
        selected = selected === item ? null : item;
        updateSelection();
    }

    bands
        .attr('class', 'flow-band')
        .on('click', (event, d) => toggle(d));

    blocks
        .on('click', (event, d) => toggle(d))
        .on('keydown', (event, d) => {
            if (event.key === 'Enter' || event.key === ' ') {
                event.preventDefault();
                toggle(d);
            }
        })
        .on('mouseover', (event, d) => showTooltip(event, d.title, [`${collectFromLinks(d, 'bugs').size} exploited bugs`]))
        .on('mousemove', moveTooltip)
        .on('mouseout', hideTooltip);

    d3.select('#flow-reset').on('click', () => {
        selected = null;
        updateSelection();
    });

    updateSelection();
}
