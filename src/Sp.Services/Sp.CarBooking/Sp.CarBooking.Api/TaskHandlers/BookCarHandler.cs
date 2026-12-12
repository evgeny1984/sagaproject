using Camunda.Worker;
using Camunda.Worker.Variables;
using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace Sp.CarBooking.Api.TaskHandlers
{
    [HandlerTopics("book-car", LockDuration = 10_000)]
    [HandlerVariables("CARTYPE")]
    public class BookCarHandler : IExternalTaskHandler
    {
        public async Task<IExecutionResult> HandleAsync(ExternalTask externalTask, CancellationToken cancellationToken)
        {
            if (!externalTask.Variables.TryGetValue("CARTYPE", out var carTypeVariable))
            {
                return new BpmnErrorResult("BookingFailed", "Car type not provided");
            }

            var carType = ValueOf(carTypeVariable);

            await Task.Delay(1000);

            return new CompleteResult
            {
                Variables = new Dictionary<string, VariableBase>
                {
                    ["CAR-MESSAGE"] = new StringVariable($"Reserving car now: {carType}!")
                }
            };
        }

        // Camunda.Worker 0.16 exposes typed variables. The message keeps the 0.12 rendering of the untyped value
        // (P1 reference Q03/Q06): strings as is, numbers and booleans via string interpolation, null as empty.
        internal static object ValueOf(VariableBase variable) => variable switch
        {
            StringVariable v => v.Value,
            IntegerVariable v => v.Value,
            LongVariable v => v.Value,
            ShortVariable v => v.Value,
            DoubleVariable v => v.Value,
            BooleanVariable v => v.Value,
            NullVariable => null,
            _ => variable.ToString()
        };
    }
}
