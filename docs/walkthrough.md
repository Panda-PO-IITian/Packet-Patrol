# Follow a suspicious sign-in

[Run locally](../README.md#run-the-demo) · [Create a lead](../README.md#create-the-first-lead) · [Try the API](api.md)

## 1. Read the alert

Open the [public demo](http://127.0.0.1:5173/demo). The service account normally replicates data. A successful sign-in from an unfamiliar address followed by bulk access is worth investigating. The scenario scores it 9.5 out of 10. Check the reasons for that score in **AI Triage & Strategy**.

![Public credential compromise scenario with severity factors and suggested actions](screenshots/demo.png)

## 2. Separate observations from conclusions

The remaining screenshots show a private exercise populated with fictional cases. To follow along, sign in and create a new incident using the [sample alert](api.md#save-an-alert). The public demo never copies its findings into your queue.

Run analysis and investigation. The overview groups direct evidence, missing information and suggested actions. Staging records proves that the data was prepared for transfer. To decide whether it actually left the network, look for independent evidence such as an outbound transfer log.

![Saved incident overview separating direct evidence, unanswered questions and recommendations](screenshots/case.png)

## 3. Trace the proposed path

Open **Attack Path**. Follow the graph from the external address through the account to the affected resources. Check each connection against the underlying events. The graph represents the application's interpretation of the exercise.

![Attack path connecting the sign-in, account and simulated resources](screenshots/graph.png)

## 4. Review the response and record

Under **Response**, request approval for a proposed action. A different lead can review it. For a two-person rehearsal, have an analyst submit the request and a lead decide. The simulator records the decision and applies approved actions to mock assets.

Under **Timeline**, choose **Verify Chain** to check the recorded event sequence. Open **Report** to prepare the PDF and compare its conclusions with the observations from step 2.

![Timeline showing a valid chain and the event details available for review](screenshots/timeline.png)
