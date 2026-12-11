// Story chart size, using the same margin convention as the labs
const margin = { top: 30, right: 30, bottom: 40, left: 30 };
const width = 800 - margin.left - margin.right;
const height = 460 - margin.top - margin.bottom;

const dotRadius = 2.8;
const swarmY = height / 2 - 10; // vertical center of the timeline swarm
const ink = '#222222';
const t = 900; // 900ms per transition
const duration = window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 0 : t;

// Okabe-Ito colors, the same colorblind-safe palette as lab 8. Gray is for bugs outside the named families.
const families = [
    { name: 'Memory safety', color: '#d55e00' },                     // red-orange
    { name: 'Injection', color: '#0072b2' },                         // blue
    { name: 'Authentication and access control', color: '#009e73' }, // green
    { name: 'File and path handling', color: '#e69f00' },            // orange-yellow
    { name: 'Input validation', color: '#cc79a7' },                  // pink
    { name: 'Deserialization', color: '#56b4e9' },                   // sky blue
    { name: 'Other', color: '#9aa5b1' },                             // gray
    { name: 'Unknown', color: '#c8ced6' },                           // light gray
];
const namedFamilies = families.filter(f => f.name !== 'Other' && f.name !== 'Unknown');
const familyColor = d3.scaleOrdinal(families.map(f => f.name), families.map(f => f.color));

// What the story chart shows at each slider stop, matching data-step in index.html
const steps = [
    { label: 'All bugs', layout: 'timeline', colorBy: 'ink' },
    { label: 'Launch', layout: 'timeline', colorBy: 'ink', notes: [{ date: new Date(2021, 10, 3), text: 'The catalog launched on November 3, 2021' }] },
    { label: 'Flaw types', layout: 'timeline', colorBy: 'family' },
    { label: 'Families', layout: 'clusters', colorBy: 'family' },
    { label: 'Ransomware', layout: 'clusters', colorBy: 'family', rings: true, focus: d => d.ransomware },
    { label: 'Memory safety', layout: 'timeline', colorBy: 'family', focus: d => d.family === 'Memory safety', yearShares: 'Memory safety' },
];

window.addEventListener('load', init);

async function init() {
    const rows = await d3.csv('data/kev_paths.csv');
    const bugs = formatData(rows);

    fillStats(bugs);
    drawLegend();

    const layouts = computeLayouts(bugs);
    const updateStory = drawDotChart('#story-vis', bugs, layouts);
    setUpStorySlider(updateStory);

    drawFlowChart(bugs);
    setUpWhatIf(bugs, drawDotChart('#whatif-vis', bugs, layouts));
}

// The CSV has one row per path (bug, flaw type, attack pattern, technique). Group the rows into one object per bug.
function formatData(rows) {
    const parseDate = d3.timeParse('%Y-%m-%d');
    const bugsById = new Map();

    rows.forEach(d => {
        if (!bugsById.has(d.cve_id)) {
            bugsById.set(d.cve_id, {
                id: d.cve_id,
                vendor: d.vendor,
                product: d.product,
                date: parseDate(d.date_added),
                ransomware: d.ransomware === 'Known',
                families: new Set(),
                flawTypes: new Map(), // CWE id -> CWE name
                paths: [],
            });
        }
        const bug = bugsById.get(d.cve_id);
        bug.families.add(d.flaw_family);
        if (d.cwe_id) bug.flawTypes.set(d.cwe_id, d.cwe_name);
        bug.paths.push({
            family: d.flaw_family,
            cweId: d.cwe_id,
            cweName: d.cwe_name,
            capecId: d.capec_id,
            capecName: d.capec_name,
            tactics: d.attack_tactics ? d.attack_tactics.split(';') : [],
        });
    });

    const bugs = [...bugsById.values()];
    bugs.forEach(bug => {
        // A bug with flaw types in two families is colored by the first one in the families list
        bug.family = families.find(f => bug.families.has(f.name)).name;
        bug.year = bug.date.getFullYear();
        bug.patterns = new Set(bug.paths.map(p => p.capecId).filter(Boolean));
    });
    return bugs.sort((a, b) => a.date - b.date);
}

// Fill every <span data-stat="..."> in the page text with a number computed from the data
function fillStats(bugs) {
    const perDay = d3.rollup(bugs, v => v.length, d => +d.date);
    const familyCounts = d3.rollup(bugs, v => v.length, d => d.family);
    const topFamily = d3.greatest(namedFamilies, f => familyCounts.get(f.name) ?? 0);
    const [firstYear, lastYear] = d3.extent(bugs, d => d.year);

    const stats = {
        'total': d3.format(',')(bugs.length),
        'launch-count': d3.max(perDay.values()),
        'ransomware': bugs.filter(d => d.ransomware).length,
        'top-family': topFamily.name,
        'top-family-count': familyCounts.get(topFamily.name),
        'first-year': firstYear,
        'last-year': lastYear,
        'memory-first': d3.format('.0%')(familyShare(bugs, 'Memory safety', firstYear)),
        'memory-last': d3.format('.0%')(familyShare(bugs, 'Memory safety', lastYear)),
        'latest-date': d3.timeFormat('%B %-d, %Y')(bugs[bugs.length - 1].date),
    };
    d3.selectAll('[data-stat]').text(function () { return stats[this.dataset.stat]; });
}

function familyShare(bugs, family, year) {
    const added = bugs.filter(d => d.year === year);
    return added.filter(d => d.family === family).length / added.length;
}

function drawLegend() {
    const items = d3.select('#legend')
        .selectAll('li')
        .data(families)
        .join('li');
    items.append('span').attr('class', 'swatch').style('background', d => d.color);
    items.append('span').text(d => d.name);
}

// Tooltip helpers, following the lab tooltip pattern
function showTooltip(event, title, lines) {
    const tooltip = d3.select('#tooltip').style('display', 'block').html('');
    tooltip.append('strong').text(title);
    lines.forEach(line => tooltip.append('div').text(line));
    moveTooltip(event);
}

function moveTooltip(event) {
    const tooltip = d3.select('#tooltip');
    const tooltipWidth = tooltip.node().offsetWidth;
    const fitsRight = event.clientX + 12 + tooltipWidth < window.innerWidth;
    tooltip
        .style('left', (fitsRight ? event.pageX + 12 : event.pageX - 12 - tooltipWidth) + 'px')
        .style('top', (event.pageY - 20) + 'px');
}

function hideTooltip() {
    d3.select('#tooltip').style('display', 'none');
}

// Run a force simulation to the end and return each bug's final position, keyed by bug id
function settle(bugs, targetX, targetY, xStrength, yStrength) {
    const nodes = bugs.map(d => ({ id: d.id, tx: targetX(d), ty: targetY(d), x: targetX(d), y: targetY(d) }));
    const simulation = d3.forceSimulation(nodes)
        .force('x', d3.forceX(d => d.tx).strength(xStrength))
        .force('y', d3.forceY(d => d.ty).strength(yStrength))
        .force('collide', d3.forceCollide(dotRadius + 0.6))
        .stop();
    for (let i = 0; i < 300; i++) simulation.tick();
    return new Map(nodes.map(d => [d.id, { x: d.x, y: d.y }]));
}

// Compute every dot position once: along the timeline, and grouped into one cluster per family
function computeLayouts(bugs) {
    const xScale = d3.scaleTime()
        .domain(d3.extent(bugs, d => d.date)).nice(d3.timeYear)
        .range([0, width]);
    // A strong x pull keeps each dot on its date; a weak y pull lets the dots spread into a swarm
    const timeline = settle(bugs, d => xScale(d.date), () => swarmY, 1, 0.06);

    // Biggest family first, laid out in a 4 by 2 grid
    const counts = d3.rollup(bugs, v => v.length, d => d.family);
    const centers = new Map(
        families
            .filter(f => counts.has(f.name))
            .sort((a, b) => counts.get(b.name) - counts.get(a.name))
            .map((f, i) => [f.name, {
                count: counts.get(f.name),
                x: width / 8 + (i % 4) * (width / 4),
                y: i < 4 ? 115 : 300,
            }])
    );
    const clusters = settle(bugs, d => centers.get(d.family).x, d => centers.get(d.family).y, 0.12, 0.12);
    centers.forEach((center, family) => {
        center.top = d3.min(bugs.filter(d => d.family === family), d => clusters.get(d.id).y) - dotRadius;
    });

    return { xScale, timeline, clusters, centers };
}

// Draw the dots once and return an update function that moves and restyles them for a step
function drawDotChart(selector, bugs, layouts) {
    const svg = d3.select(selector)
        .append('svg')
        .attr('viewBox', `0 0 ${width + margin.left + margin.right} ${height + margin.top + margin.bottom}`)
        .append('g')
        .attr('transform', `translate(${margin.left},${margin.top})`);

    const xAxis = svg.append('g')
        .attr('transform', `translate(0,${height})`)
        .call(d3.axisBottom(layouts.xScale).ticks(d3.timeYear.every(1)).tickSizeOuter(0));

    // Layers keep notes and labels behind the dots
    const noteLayer = svg.append('g');
    const shareLayer = svg.append('g');
    const dotLayer = svg.append('g');
    const clusterLabelLayer = svg.append('g');

    const dots = dotLayer.selectAll('circle')
        .data(bugs, d => d.id)
        .join(enter =>
            enter.append('circle')
                .attr('r', dotRadius)
                .attr('cx', d => layouts.timeline.get(d.id).x)
                .attr('cy', d => layouts.timeline.get(d.id).y)
                .attr('fill', ink)
                .on('mouseover', (event, d) => showTooltip(event, d.id, bugTooltipLines(d)))
                .on('mousemove', moveTooltip)
                .on('mouseout', hideTooltip)
        );

    // Two lines per cluster: the family name, then its count
    const clusterLabels = clusterLabelLayer.selectAll('text')
        .data([...layouts.centers])
        .join('text')
        .attr('class', 'chart-label strong')
        .attr('text-anchor', 'middle')
        .attr('opacity', 0);
    clusterLabels.append('tspan')
        .attr('x', ([, c]) => c.x)
        .attr('y', ([, c]) => c.top - 22)
        .text(([family]) => family);
    clusterLabels.append('tspan')
        .attr('x', ([, c]) => c.x)
        .attr('y', ([, c]) => c.top - 8)
        .text(([, c]) => `${c.count} bugs`);

    function drawNotes(notes) {
        const note = noteLayer.selectAll('g')
            .data(notes, d => d.text)
            .join(enter => {
                const g = enter.append('g');
                g.append('line');
                g.append('text').attr('class', 'chart-label');
                return g;
            });
        note.select('line')
            .attr('class', d => d.dashed ? 'note-line dashed' : 'note-line')
            .attr('x1', d => layouts.xScale(d.date))
            .attr('x2', d => layouts.xScale(d.date))
            .attr('y1', 0)
            .attr('y2', height);
        note.select('text')
            .attr('x', d => layouts.xScale(d.date) + 6)
            .attr('y', 0)
            .text(d => d.text);
    }

    // Print a family's share of each year's new bugs just above the axis
    function drawYearShares(family) {
        const years = family ? d3.groups(bugs, d => d.year) : [];
        shareLayer.selectAll('text.share')
            .data(years, ([year]) => year)
            .join('text')
            .attr('class', 'share chart-label strong')
            .attr('text-anchor', 'middle')
            .attr('x', ([year]) => layouts.xScale(new Date(year, 6, 1)))
            .attr('y', height - 12)
            .attr('fill', familyColor(family))
            .text(([year]) => d3.format('.0%')(familyShare(bugs, family, year)));
        shareLayer.selectAll('text.share-title')
            .data(family ? [family] : [])
            .join('text')
            .attr('class', 'share-title chart-label muted')
            .attr('y', height - 30)
            .text(d => `${d} share of each year's new bugs`);
    }

    return function update({ layout = 'timeline', colorBy = 'family', focus = null, hollow = null, rings = false, notes = [], yearShares = null }) {
        const positions = layouts[layout];
        const colorOf = d => colorBy === 'ink' ? ink : familyColor(d.family);
        const isHollow = d => Boolean(hollow && hollow(d));

        dots.transition().duration(duration)
            .attr('cx', d => positions.get(d.id).x)
            .attr('cy', d => positions.get(d.id).y)
            .attr('fill', d => isHollow(d) ? 'none' : colorOf(d))
            .attr('stroke', d => isHollow(d) ? colorOf(d) : (rings && d.ransomware ? ink : 'none'))
            .attr('stroke-width', d => isHollow(d) ? 1 : 1.6)
            .attr('opacity', d => focus && !focus(d) ? 0.15 : 1);

        xAxis.transition().duration(duration).attr('opacity', layout === 'timeline' ? 1 : 0);
        clusterLabels.transition().duration(duration).attr('opacity', layout === 'clusters' ? 1 : 0);
        drawNotes(layout === 'timeline' ? notes : []);
        drawYearShares(layout === 'timeline' ? yearShares : null);
    };
}

function bugTooltipLines(bug) {
    const flaws = bug.flawTypes.size === 0
        ? 'No flaw type listed'
        : [...bug.flawTypes].map(([id, name]) => name ? `${id} ${name}` : id).join('; ');
    const lines = [
        `${bug.vendor} ${bug.product}`,
        `Added ${d3.timeFormat('%B %-d, %Y')(bug.date)}`,
        `Flaw: ${flaws}`,
        `Family: ${bug.family}`,
    ];
    if (bug.ransomware) lines.push('Used in ransomware campaigns');
    return lines;
}

// A horizontal slider with one dot per story step, built like the year slider in lab 8.
// Back and Next move the slider one stop, and the slider's onchange updates the chart and caption.
function setUpStorySlider(updateStory) {
    const sliderWidth = 520;
    const sliderPadding = 60;
    let currentStep = null;

    const slider = d3.sliderHorizontal()
        .min(0)
        .max(steps.length - 1)
        .step(1)
        .width(sliderWidth)
        .tickValues(d3.range(steps.length))
        .tickFormat(i => steps[i].label)
        .displayValue(false)
        .default(0)
        .on('onchange', val => showStep(Math.round(val)));

    const sliderGroup = d3.select('#story-slider')
        .append('svg')
        .attr('viewBox', `0 0 ${sliderWidth + 2 * sliderPadding} 60`)
        .append('g')
        .attr('transform', `translate(${sliderPadding},16)`)
        .call(slider);

    // Draw a dot on every tick; clicking a dot jumps to that step
    sliderGroup.selectAll('.tick')
        .append('circle')
        .attr('class', 'step-dot')
        .attr('r', 6)
        .on('click', (event, i) => slider.value(i));

    d3.select('#step-back').on('click', () => slider.value(Math.max(0, currentStep - 1)));
    d3.select('#step-next').on('click', () => slider.value(Math.min(steps.length - 1, currentStep + 1)));

    function showStep(i) {
        if (i === currentStep) return;
        currentStep = i;
        const state = steps[i];
        sliderGroup.selectAll('.step-dot').classed('is-active', d => d <= i);
        d3.selectAll('.caption').style('display', function () { return +this.dataset.step === i ? null : 'none'; });
        d3.select('#legend').classed('is-hidden', state.colorBy === 'ink');
        d3.select('#step-back').property('disabled', i === 0);
        d3.select('#step-next').property('disabled', i === steps.length - 1);
        updateStory(state);
    }

    showStep(0);
}
