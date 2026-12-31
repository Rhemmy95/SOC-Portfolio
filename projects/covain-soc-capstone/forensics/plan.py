"""Render a group-specific IRIS work plan locally. No network, secrets or write access."""

from argparse import ArgumentParser


# The order corresponds to one baseline task, an investigation and a peer check.
EXERCISES = {
    "G1": (
        ("Check the Flask host and log access",
         "Compare the archived gateway log and ticket database. Explain how the parent "
         "directory affects readability. Request dated access metadata and identify "
         "the authorized log reader without opening either file."),
        ("Match the gateway events to the host",
         "Reconcile the gateway and upstream status for each request with the Wazuh "
         "agent and source time. Classify each as blocked, forwarded or unresolved. "
         "Separate the sign-out record and explain the limits of attribution."),
        ("Test the dispatch impact claim",
         "Compare isolation, error, degradation and recovery times. Test a gateway-only "
         "explanation against a service interruption. Request the record that would "
         "establish whether dispatch was affected. Give the dispatcher a recommendation."),
    ),
    "G2": (
        ("Separate Tomcat and gateway evidence",
         "Account for the log archive, ticket database and scanner gateway audit log. "
         "State the reader to confirm and one file or directory evidence gap for each. "
         "Explain which component owns each record and how to verify collection continuity."),
        ("Bound the Tomcat interruption",
         "Order restart, error, degradation and recovery by source time. Bound the "
         "observed interval. Distinguish a container restart from a host reboot and "
         "identify the first evidence of a successful user transaction."),
        ("Challenge the recovery conclusion",
         "Compare the original runtime, isolation changes, restored settings and "
         "replacement. Give an alternative explanation and a record that would test it. "
         "Advise whether registration can resume. Address applicant data separately."),
    ),
    "G3": (
        ("Check PHP storage and collector scope",
         "Compare archive readability, database permissions and directory restrictions. "
         "Request dated evidence of rotation and approved readers. Explain which "
         "monitoring function must survive any change."),
        ("Separate host, container and image identity",
         "Track the host, container ID, image digest and isolation setting in separate "
         "columns. Reconcile the baseline, deviation, restoration and replacement. "
         "Identify which values changed and which remain unknown."),
        ("Review evidence for roster recovery",
         "Compare degradation and recovery with image and container changes. Weigh "
         "a planned release against unexpected drift. Request a dated integrity record "
         "and advise whether supervisors should rely on the online roster."),
    ),
}


def plan(group):
    """Return three ordered, non-executable task cards for a single group."""
    cards = []
    for number, (title, question) in enumerate(EXERCISES[group], 1):
        case = "permissions" if number == 1 else "investigation"
        review = ("Reopen the flow independently. Cite the original note and record "
                  "agreement or a correction. " if number == 3 else "")
        evidence = ("dated file-permission observation" if number == 1
                    else "Wazuh event ID, agent name and source time")
        view = ("Check File integrity against the dated permission evidence in IRIS. "
                "A missing change cannot establish who read a file. " if number == 1 else
                "Open IRIS cases > Linked alerts. Keep the Test label and match the "
                "Wazuh event ID, rule and source time. Treat Processes as a snapshot. ")
        cards.append(
            f"## {group}-VR-{number:02} | {title}\n\n"
            f"Use the existing {case} case for {group}. Assign the current team. "
            "Preserve an existing task code, assignment and status.\n\n"
            "Open Covain Endpoint Security through Authentik. Check Endpoints. "
            f"{view}Open Forensics > Open Velociraptor. "
            "Find the saved Generic.Client.Info collection. Check the endpoint "
            "and flow against the inventory alert. Stop on a mismatch. "
            f"{review}{question}\n\n"
            "Draft in Response. Convert WAT to UTC by subtracting one hour. "
            f"Copy to IRIS Notes and save the flow, UTC times, observed field, {evidence}, "
            "confidence, limitations and next owner. Reopen the saved note. "
            "Keep raw results in Velociraptor."
        )
    return cards


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("group", choices=EXERCISES)
    print("\n\n".join(plan(parser.parse_args().group)))
