// Count what removing `family` from `fromYear` on would have prevented
function whatIfOutcome(bugs, family, fromYear) {
    const later = bugs.filter(d => d.year >= fromYear);
    const remaining = later.filter(d => !d.families.has(family));
    const patternsOf = list => new Set(list.flatMap(d => [...d.patterns]));
    return {
        later: later.length,
        prevented: later.length - remaining.length,
        patternsBefore: patternsOf(later).size,
        patternsAfter: patternsOf(remaining).size,
    };
}

function setUpWhatIf(bugs, updateChart) {
    const [firstYear, lastYear] = d3.extent(bugs, d => d.year);
    let selectedFamily = null;
    let fromYear = firstYear;

    d3.select('#year-input')
        .attr('min', firstYear)
        .attr('max', lastYear)
        .property('value', firstYear)
        .on('input', function () {
            fromYear = +this.value;
            updateWhatIf();
        });

    const buttons = d3.select('#family-buttons')
        .selectAll('button')
        .data(namedFamilies)
        .join('button')
        .attr('type', 'button')
        .attr('class', 'family-button')
        .style('--family-color', d => d.color)
        .text(d => d.name)
        .on('click', (event, d) => {
            selectedFamily = selectedFamily === d.name ? null : d.name;
            updateWhatIf();
        });

    d3.select('#best-button').on('click', () => {
        selectedFamily = d3.greatest(namedFamilies, f => whatIfOutcome(bugs, f.name, fromYear).prevented).name;
        updateWhatIf();
    });

    d3.select('#whatif-reset').on('click', () => {
        selectedFamily = null;
        fromYear = firstYear;
        updateWhatIf();
    });

    function updateWhatIf() {
        d3.select('#year-input').property('value', fromYear).property('disabled', selectedFamily === null);
        d3.select('#year-output').text(fromYear);
        buttons.attr('aria-pressed', d => String(d.name === selectedFamily));

        const removed = d => selectedFamily !== null && d.families.has(selectedFamily) && d.year >= fromYear;
        updateChart({
            layout: 'timeline',
            colorBy: 'family',
            hollow: removed,
            focus: selectedFamily ? d => d.families.has(selectedFamily) : null,
            notes: selectedFamily ? [{ date: new Date(fromYear, 0, 1), text: `${selectedFamily} removed from here`, dashed: true }] : [],
        });
        showResults();
    }

    function showResults() {
        if (selectedFamily === null) {
            d3.select('#prevented-text').text('Start by picking a family above, then move the year slider.');
            d3.select('#patterns-text').text('');
            d3.select('#patching-text').text('');
            d3.selectAll('.progress-bar').style('width', '0%');
            return;
        }
        const result = whatIfOutcome(bugs, selectedFamily, fromYear);
        const percent = d3.format('.0%');

        d3.select('#prevented-text')
            .text(`This would have prevented ${result.prevented} of the ${result.later} exploited bugs added since ${fromYear} (${percent(result.prevented / result.later)}).`);
        d3.select('#prevented-bar')
            .style('width', percent(result.prevented / result.later))
            .style('background-color', familyColor(selectedFamily));

        d3.select('#patterns-text')
            .text(`The bugs that are left can still be used for ${result.patternsAfter} of the ${result.patternsBefore} attack patterns.`);
        d3.select('#patterns-bar')
            .style('width', percent(result.patternsAfter / Math.max(1, result.patternsBefore)))
            .style('background-color', ink);

        d3.select('#patching-text')
            .text(`Patching instead would mean ${result.prevented} separate fixes, in which each one is shipped after attackers were already using the bug.`);
    }

    updateWhatIf();
}
